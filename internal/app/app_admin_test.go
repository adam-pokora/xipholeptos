//go:build linux

package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xipholeptos/internal/app"
	"xipholeptos/internal/config"
	"xipholeptos/internal/logging"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) issue(t *testing.T, cn string, server bool) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

type issued struct {
	Token    string `json:"token"`
	ClientID string `json:"client_id"`
}

func TestAdminTokenIssuanceOverMTLSAndUnixSocket(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "admin-ca")
	srvCert, srvKey := ca.issue(t, "xipholeptos-admin", true)
	cliCert, cliKey := ca.issue(t, "service-a", false)
	rogue := newTestCA(t, "rogue-ca")
	rogueCert, rogueKey := rogue.issue(t, "service-a", false)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	proxyPort, adminPort := freePort(t), freePort(t)
	sock := filepath.Join(dir, "admin.sock")
	cfgPath := writeFile(t, dir, "cfg.yaml", []byte(fmt.Sprintf(`
listen:
  address: 127.0.0.1
  port: %d
  admin_address: 127.0.0.1
  admin_port: %d
  admin_unix_socket: %s
  admin_tls:
    cert_file: %s
    key_file: %s
    client_ca_file: %s
allowlist:
  hosts: [127.0.0.1]
client_auth:
  enabled: true
  token:
    ttl: 5m
  bootstrap:
    - type: mtls
      identity_field: cn
    - type: unix_peercred
`, proxyPort, adminPort, sock,
		writeFile(t, dir, "srv.crt", srvCert), writeFile(t, dir, "srv.key", srvKey), writeFile(t, dir, "ca.crt", ca.pem))))

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	logger, _ := logging.New(logging.Options{Writer: io.Discard})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx, cfg, logger) }()
	defer func() {
		cancel()
		<-done
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("admin socket not removed on shutdown: %v", err)
		}
	}()

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.pem)
	adminURL := fmt.Sprintf("https://127.0.0.1:%d/v1/tokens", adminPort)
	tlsClient := func(certPEM, keyPEM []byte) *http.Client {
		cfg := &tls.Config{RootCAs: roots}
		if certPEM != nil {
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			// Always present the cert, even when its issuer is not in the server's acceptable CAs.
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
		}
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	}

	var resp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err = tlsClient(cliCert, cliKey).Post(adminURL, "", nil)
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("mTLS issue: %v", err)
	}
	var tok issued
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || tok.ClientID != "service-a" {
		t.Fatalf("mTLS issue: code=%d resp=%+v", resp.StatusCode, tok)
	}

	if resp, err := tlsClient(nil, nil).Post(adminURL, "", nil); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no client cert: resp=%v err=%v; want 401", resp, err)
	}
	if resp, err := tlsClient(rogueCert, rogueKey).Post(adminURL, "", nil); err == nil {
		resp.Body.Close()
		t.Fatalf("untrusted client cert accepted: code=%d", resp.StatusCode)
	}

	unixClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	resp, err = unixClient.Post("http://admin/v1/tokens", "", nil)
	if err != nil {
		t.Fatalf("unix issue: %v", err)
	}
	var utok issued
	_ = json.NewDecoder(resp.Body).Decode(&utok)
	resp.Body.Close()
	if want := fmt.Sprintf("uid:%d", os.Getuid()); resp.StatusCode != http.StatusCreated || utok.ClientID != want {
		t.Fatalf("unix issue: code=%d resp=%+v want client_id %s", resp.StatusCode, utok, want)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode: %v %v", fi, err)
	}

	proxyClient := func(token string) *http.Client {
		proxyURL, _ := url.Parse(fmt.Sprintf("http://x:%s@127.0.0.1:%d", token, proxyPort))
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	}
	for _, tc := range []struct {
		token string
		want  int
	}{{tok.Token, http.StatusNoContent}, {utok.Token, http.StatusNoContent}, {"xip_bogus", http.StatusProxyAuthRequired}} {
		resp, err := proxyClient(tc.token).Get(upstream.URL + "/")
		if err != nil {
			t.Fatalf("proxy request: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("proxy with token %.8s…: code=%d want %d", tc.token, resp.StatusCode, tc.want)
		}
	}
}
