package mitm_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"xipholeptos/internal/mitm"
)

func TestMintDNSAndIP(t *testing.T) {
	certPEM, keyPEM := mustTestCA(t)
	auth, err := mitm.NewAuthority(certPEM, keyPEM, time.Hour, 16)
	if err != nil {
		t.Fatal(err)
	}
	dnsCert, err := auth.Certificate("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(dnsCert.Leaf.DNSNames) != 1 || dnsCert.Leaf.DNSNames[0] != "api.example.com" {
		t.Fatalf("dns SAN=%v", dnsCert.Leaf.DNSNames)
	}
	if len(dnsCert.Leaf.IPAddresses) != 0 {
		t.Fatalf("unexpected IP SAN")
	}
	_, ok := dnsCert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("expected ECDSA leaf key")
	}

	ipCert, err := auth.Certificate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ipCert.Leaf.IPAddresses) != 1 || !ipCert.Leaf.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("ip SAN=%v", ipCert.Leaf.IPAddresses)
	}

	// Cache hit
	again, err := auth.Certificate("api.example.com")
	if err != nil || again.Leaf.SerialNumber.Cmp(dnsCert.Leaf.SerialNumber) != 0 {
		t.Fatalf("cache miss unexpected")
	}
}

func TestAssertHostSNI(t *testing.T) {
	if err := mitm.AssertHostSNIEqual("API.Example.COM:443", "api.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := mitm.AssertHostSNIEqual("a.example.com:443", "b.example.com"); err == nil {
		t.Fatal("expected mismatch")
	}
	if err := mitm.AssertHostSNIEqual("127.0.0.1:8443", ""); err != nil {
		t.Fatalf("IP without SNI should be ok: %v", err)
	}
	if err := mitm.AssertHostSNIEqual("api.example.com:443", ""); err == nil {
		t.Fatal("hostname without SNI should fail")
	}
}

func mustTestCA(t *testing.T) (certPEM, keyPEM []byte) {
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
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}
