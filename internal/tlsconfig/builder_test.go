package tlsconfig

import (
	"crypto/tls"
	"testing"

	"xipholeptos/internal/config"
)

func TestBuilderDefaults(t *testing.T) {
	cfg := config.TLSConfig{}
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	server := b.Server()
	if server.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected min version TLS1.2, got %v", server.MinVersion)
	}
	if server.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("expected max version TLS1.3, got %v", server.MaxVersion)
	}
	if len(server.CipherSuites) == 0 {
		t.Fatalf("expected cipher suites to be populated")
	}
	if len(server.CurvePreferences) == 0 {
		t.Fatalf("expected curve preferences to be populated")
	}
}

func TestBuilderClientConfig(t *testing.T) {
	cfg := config.TLSConfig{Curves: []string{"X25519"}}
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	client := b.Client()
	if got := client.NextProtos; len(got) == 0 || got[0] != "h2" {
		t.Fatalf("unexpected NextProtos %v", got)
	}
}

func TestBuilderInvalidCipher(t *testing.T) {
	cfg := config.TLSConfig{CipherSuites: []string{"TLS_FAKE"}}
	if _, err := New(cfg); err == nil {
		t.Fatalf("expected error for unknown cipher suite")
	}
}
