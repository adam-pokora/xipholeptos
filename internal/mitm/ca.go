package mitm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// Authority mints and caches per-host leaf certificates for CONNECT MITM.
type Authority struct {
	caCert *x509.Certificate
	caKey  crypto.Signer
	ttl    time.Duration
	max    int
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]*leafEntry
	group singleflight.Group
}

type leafEntry struct {
	cert      *tls.Certificate
	expiresAt time.Time
}

// LoadAuthority reads a PEM MITM CA certificate and key from disk.
func LoadAuthority(certFile, keyFile string, ttl time.Duration, cacheMax int) (*Authority, error) {
	if ttl <= 0 {
		return nil, errors.New("leaf ttl must be > 0")
	}
	if cacheMax <= 0 {
		cacheMax = 1024
	}
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("read mitm ca cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read mitm ca key: %w", err)
	}
	return NewAuthority(certPEM, keyPEM, ttl, cacheMax)
}

// NewAuthority parses PEM bytes into an Authority.
func NewAuthority(certPEM, keyPEM []byte, ttl time.Duration, cacheMax int) (*Authority, error) {
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := parseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("mitm certificate must be a CA")
	}
	return &Authority{
		caCert: cert,
		caKey:  key,
		ttl:    ttl,
		max:    cacheMax,
		now:    time.Now,
		cache:  make(map[string]*leafEntry),
	}, nil
}

// Certificate returns a tls.Certificate for host (hostname or IP), minting on miss.
func (a *Authority) Certificate(host string) (*tls.Certificate, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, errors.New("empty host")
	}
	now := a.now()
	if cert, ok := a.getCached(host, now); ok {
		return cert, nil
	}
	v, err, _ := a.group.Do(host, func() (any, error) {
		if cert, ok := a.getCached(host, a.now()); ok {
			return cert, nil
		}
		cert, err := a.mint(host)
		if err != nil {
			return nil, err
		}
		a.putCached(host, cert, a.now().Add(a.ttl))
		return cert, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*tls.Certificate), nil
}

// ServerTLSConfig returns an http/1.1-only server TLS config that selects leaves by SNI.
func (a *Authority) ServerTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := chi.ServerName
			if name == "" {
				return nil, errors.New("missing SNI")
			}
			return a.Certificate(name)
		},
	}
}

func (a *Authority) getCached(host string, now time.Time) (*tls.Certificate, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.cache[host]
	if !ok || !e.expiresAt.After(now) {
		if ok {
			delete(a.cache, host)
		}
		return nil, false
	}
	return e.cert, true
}

func (a *Authority) putCached(host string, cert *tls.Certificate, expiresAt time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.cache) >= a.max {
		// Drop one arbitrary entry.
		for k := range a.cache {
			delete(a.cache, k)
			break
		}
	}
	a.cache[host] = &leafEntry{cert: cert, expiresAt: expiresAt}
}

func (a *Authority) mint(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("serial: %w", err)
	}
	now := a.now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(a.ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.caCert, &key.PublicKey, a.caKey)
	if err != nil {
		return nil, fmt.Errorf("create leaf: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, a.caCert.Raw},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	host = strings.Trim(host, "[]")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(host)
}

func parseCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM certificate block")
	}
	return x509.ParseCertificate(block.Bytes)
}

func parseKeyPEM(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM key block")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("pkcs8 key is not a signer")
		}
		return signer, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported private key type")
}

// HostFromAuthority extracts the host (no port) from a CONNECT authority.
func HostFromAuthority(authority string) string {
	return normalizeHost(authority)
}

// AssertHostSNIEqual checks CONNECT host equals TLS SNI (case-insensitive, no port).
// Empty SNI is allowed only when CONNECT targets an IP literal (clients often omit SNI for IPs).
func AssertHostSNIEqual(connectAuthority, sni string) error {
	ch := HostFromAuthority(connectAuthority)
	if ch == "" {
		return errors.New("missing connect host")
	}
	sh := normalizeHost(sni)
	if sh == "" {
		if net.ParseIP(ch) != nil {
			return nil
		}
		return errors.New("missing SNI for hostname CONNECT")
	}
	if ch != sh {
		return fmt.Errorf("CONNECT host %q != SNI %q", ch, sh)
	}
	return nil
}

// AssertInnerHostEqual checks inner HTTP Host matches CONNECT host.
func AssertInnerHostEqual(connectAuthority, innerHost string) error {
	ch := HostFromAuthority(connectAuthority)
	ih := normalizeHost(innerHost)
	if ch == "" || ih == "" {
		return errors.New("missing connect or inner host")
	}
	if ch != ih {
		return fmt.Errorf("CONNECT host %q != Host %q", ch, ih)
	}
	return nil
}
