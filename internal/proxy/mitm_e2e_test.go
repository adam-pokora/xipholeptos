package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/config"
	"xipholeptos/internal/filter"
	"xipholeptos/internal/mitm"
	"xipholeptos/internal/store"
)

func TestMITME2EHappyPath(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		w.Header().Set("X-Upstream", "ok")
		_, _ = w.Write([]byte("hello"))
	}))
	defer upstream.Close()

	upURL, _ := url.Parse(upstream.URL)
	authority := upURL.Host

	mitmAuth, mitmPool := mustMITMAuthority(t)
	handler := mustMITMHandler(t, mitmAuth, authority, nil, true)

	// Force MITM transport to trust upstream test cert.
	handler.mitmTransport = &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
			MinVersion:         tls.VersionTLS12,
		},
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: authority},
		Host:   authority,
		Header: make(http.Header),
	}
	req = req.WithContext(context.Background())
	rw := &hijackResponseWriter{conn: serverConn, header: make(http.Header)}

	done := make(chan struct{})
	go func() {
		handler.handleConnect(rw, req)
		close(done)
	}()

	br := bufio.NewReader(clientConn)
	mustReadCONNECT200(t, br)

	host := mitm.HostFromAuthority(authority)
	tlsConn := tls.Client(&prefixConn{Reader: br, Writer: clientConn, Conn: clientConn}, &tls.Config{
		ServerName: host,
		RootCAs:    mitmPool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("client TLS: %v", err)
	}

	httpReq, _ := http.NewRequest(http.MethodGet, "https://"+authority+"/", nil)
	httpReq.Host = host
	if err := httpReq.Write(tlsConn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), httpReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if upstreamHits != 1 {
		t.Fatalf("upstream hits=%d", upstreamHits)
	}
	fastCloseTLS(t, tlsConn)
	_ = clientConn.Close()
	waitDone(t, done)
}

func TestMITMSNIMismatchCloses(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream should not be hit")
	}))
	defer upstream.Close()
	authority := strings.TrimPrefix(upstream.URL, "https://")

	mitmAuth, mitmPool := mustMITMAuthority(t)
	handler := mustMITMHandler(t, mitmAuth, authority, nil, true)
	handler.mitmTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: authority}, Host: authority, Header: make(http.Header)}).
		WithContext(context.Background())
	rw := &hijackResponseWriter{conn: serverConn, header: make(http.Header)}
	done := make(chan struct{})
	go func() {
		handler.handleConnect(rw, req)
		close(done)
	}()

	br := bufio.NewReader(clientConn)
	mustReadCONNECT200(t, br)

	// SNI disagrees with CONNECT host → handshake fails fast.
	tlsConn := tls.Client(&prefixConn{Reader: br, Writer: clientConn, Conn: clientConn}, &tls.Config{
		ServerName: "other.example.com",
		RootCAs:    mitmPool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	err := tlsConn.Handshake()
	if err == nil {
		t.Fatal("expected handshake failure on SNI mismatch")
	}
	fastCloseTLS(t, tlsConn)
	_ = clientConn.Close()
	waitDone(t, done)
}

func TestMITMInnerHostMismatch(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("should not hit upstream")
	}))
	defer upstream.Close()
	authority := strings.TrimPrefix(upstream.URL, "https://")
	host := mitm.HostFromAuthority(authority)

	mitmAuth, mitmPool := mustMITMAuthority(t)
	handler := mustMITMHandler(t, mitmAuth, authority, nil, true)
	handler.mitmTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: authority}, Host: authority, Header: make(http.Header)}).
		WithContext(context.Background())
	rw := &hijackResponseWriter{conn: serverConn, header: make(http.Header)}
	done := make(chan struct{})
	go func() {
		handler.handleConnect(rw, req)
		close(done)
	}()

	br := bufio.NewReader(clientConn)
	mustReadCONNECT200(t, br)
	tlsConn := tls.Client(&prefixConn{Reader: br, Writer: clientConn, Conn: clientConn}, &tls.Config{
		ServerName: host,
		RootCAs:    mitmPool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	httpReq, _ := http.NewRequest(http.MethodGet, "https://evil.example/", nil)
	httpReq.Host = "evil.example"
	_ = httpReq.Write(tlsConn)
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), httpReq)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	resp.Body.Close()
	fastCloseTLS(t, tlsConn)
	_ = clientConn.Close()
	_ = serverConn.Close()
	waitDone(t, done)
}

func TestMITMFalseOpaqueTunnel(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		_, _ = w.Write([]byte("direct"))
	}))
	defer upstream.Close()
	authority := strings.TrimPrefix(upstream.URL, "https://")
	host := mitm.HostFromAuthority(authority)

	mitmAuth, _ := mustMITMAuthority(t)
	f := false
	handler := mustMITMHandler(t, mitmAuth, authority, &f, true) // mitm:false for host
	handler.mitmTransport = nil

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: authority}, Host: authority, Header: make(http.Header)}).
		WithContext(context.Background())
	rw := &hijackResponseWriter{conn: serverConn, header: make(http.Header)}
	done := make(chan struct{})
	go func() {
		handler.handleConnect(rw, req)
		close(done)
	}()

	br := bufio.NewReader(clientConn)
	mustReadCONNECT200(t, br)

	// Opaque: client TLS talks to real upstream (trust upstream cert).
	tlsConn := tls.Client(&prefixConn{Reader: br, Writer: clientConn, Conn: clientConn}, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("opaque TLS: %v", err)
	}
	httpReq, _ := http.NewRequest(http.MethodGet, "https://"+authority+"/", nil)
	httpReq.Host = host
	if err := httpReq.Write(tlsConn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), httpReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "direct" || upstreamHits != 1 {
		t.Fatalf("body=%q hits=%d", body, upstreamHits)
	}
	fastCloseTLS(t, tlsConn)
	_ = clientConn.Close()
	waitDone(t, done)
}

func TestMITMMidTunnelTokenRevocationCloses(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	authority := strings.TrimPrefix(upstream.URL, "https://")
	host := mitm.HostFromAuthority(authority)

	tokens, err := clienttoken.New(store.NewMemoryTokenStore(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok, meta, err := tokens.Issue("svc")
	if err != nil {
		t.Fatal(err)
	}
	_ = tok

	mitmAuth, mitmPool := mustMITMAuthority(t)
	handler := mustMITMHandler(t, mitmAuth, authority, nil, true)
	handler.tokens = tokens
	handler.mitmTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}},
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

	ctx := WithClientAuth(context.Background(), ClientAuth{
		ClientID:  meta.ClientID,
		TokenHash: store.HashToken(tok),
		ExpiresAt: meta.ExpiresAt,
	})
	req := (&http.Request{Method: http.MethodConnect, URL: &url.URL{Host: authority}, Host: authority, Header: make(http.Header)}).
		WithContext(ctx)
	rw := &hijackResponseWriter{conn: serverConn, header: make(http.Header)}
	done := make(chan struct{})
	go func() {
		handler.handleConnect(rw, req)
		close(done)
	}()

	br := bufio.NewReader(clientConn)
	mustReadCONNECT200(t, br)
	tlsConn := tls.Client(&prefixConn{Reader: br, Writer: clientConn, Conn: clientConn}, &tls.Config{
		ServerName: host,
		RootCAs:    mitmPool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}

	// First request OK
	httpReq, _ := http.NewRequest(http.MethodGet, "https://"+authority+"/1", nil)
	httpReq.Host = host
	_ = httpReq.Write(tlsConn)
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), httpReq)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	// Revoke mid-tunnel; next loop iteration must close without serving.
	if err := tokens.Revoke(tok); err != nil {
		t.Fatal(err)
	}
	httpReq2, _ := http.NewRequest(http.MethodGet, "https://"+authority+"/2", nil)
	httpReq2.Host = host
	_ = httpReq2.Write(tlsConn)
	_, err = http.ReadResponse(bufio.NewReader(tlsConn), httpReq2)
	if err == nil {
		t.Fatal("expected connection close after revocation")
	}
	fastCloseTLS(t, tlsConn)
	_ = clientConn.Close()
	waitDone(t, done)
}

func mustMITMHandler(t *testing.T, auth *mitm.Authority, authority string, mitmOverride *bool, globalMITM bool) *coreHandler {
	t.Helper()
	host := authority
	if h, _, err := net.SplitHostPort(authority); err == nil {
		host = h
	}
	entry := config.HostEntry{Host: host, MITM: mitmOverride}
	// Also allow by regex so AllowURL works for https://host:port/
	matcher, err := filter.New(config.AllowlistConfig{
		Hosts: []config.HostEntry{entry},
		Regex: []string{".*"},
	})
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := newForwarder(&config.Config{TLS: testTLSConfig}, noopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	policy := filter.NewMITMPolicy(config.AllowlistConfig{Hosts: []config.HostEntry{entry}}, globalMITM)
	return &coreHandler{
		matcher:    matcher,
		logger:     noopLogger{},
		forwarder:  fwd,
		mitm:       auth,
		mitmPolicy: policy,
	}
}

func mustMITMAuthority(t *testing.T) (*mitm.Authority, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-mitm-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	auth, err := mitm.NewAuthority(certPEM, keyPEM, time.Hour, 32)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return auth, pool
}

func mustReadCONNECT200(t *testing.T, br *bufio.Reader) {
	t.Helper()
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(status, "HTTP/1.1 200") {
		t.Fatalf("status=%q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			return
		}
	}
}

func fastCloseTLS(t *testing.T, c *tls.Conn) {
	t.Helper()
	if c == nil {
		return
	}
	_ = c.SetDeadline(time.Now().Add(-time.Second))
	_ = c.Close()
}

func waitDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not exit")
	}
}

// prefixConn reads first from Reader (buffered CONNECT leftover) then Conn.
type prefixConn struct {
	io.Reader
	io.Writer
	net.Conn
}

func (c *prefixConn) Read(p []byte) (int, error)  { return c.Reader.Read(p) }
func (c *prefixConn) Write(p []byte) (int, error) { return c.Writer.Write(p) }
