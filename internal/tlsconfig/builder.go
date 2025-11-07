package tlsconfig

import (
	"crypto/tls"
	"fmt"
	"sort"
	"strings"

	"xipholeptos/internal/config"
)

// Builder converts high-level TLS configuration into concrete tls.Config
// instances for server and client usage.
type Builder struct {
	minVersion   uint16
	maxVersion   uint16
	cipherSuites []uint16
	curves       []tls.CurveID
}

// New creates a Builder from the provided configuration.
func New(cfg config.TLSConfig) (*Builder, error) {
	minLabel := strings.TrimSpace(cfg.MinVersion)
	if minLabel == "" {
		minLabel = "1.2"
	}
	minVersion, err := parseVersion(minLabel)
	if err != nil {
		return nil, err
	}
	maxLabel := strings.TrimSpace(cfg.MaxVersion)
	if maxLabel == "" {
		maxLabel = "1.3"
	}
	maxVersion, err := parseVersion(maxLabel)
	if err != nil {
		return nil, err
	}
	if minVersion > maxVersion {
		return nil, fmt.Errorf("tls min version %q exceeds max version %q", minLabel, maxLabel)
	}

	ciphers, err := parseCipherSuites(cfg.CipherSuites)
	if err != nil {
		return nil, err
	}
	curves, err := parseCurves(cfg.Curves)
	if err != nil {
		return nil, err
	}

	return &Builder{
		minVersion:   minVersion,
		maxVersion:   maxVersion,
		cipherSuites: ciphers,
		curves:       curves,
	}, nil
}

// Server returns a tls.Config suitable for binding server listeners. Callers
// may extend the returned config with certificates prior to use.
func (b *Builder) Server() *tls.Config {
	if b == nil {
		return &tls.Config{}
	}
	cfg := b.baseConfig()
	cfg.NextProtos = []string{"h2", "http/1.1"}
	return cfg
}

// Client returns a tls.Config for outbound connections. The returned config has
// NextProtos set for HTTP/2 negotiation. Callers can set ServerName per
// connection when required.
func (b *Builder) Client() *tls.Config {
	if b == nil {
		return &tls.Config{}
	}
	cfg := b.baseConfig()
	cfg.NextProtos = []string{"h2", "http/1.1"}
	return cfg
}

func (b *Builder) baseConfig() *tls.Config {
	return &tls.Config{
		MinVersion:               b.minVersion,
		MaxVersion:               b.maxVersion,
		CipherSuites:             append([]uint16(nil), b.cipherSuites...),
		CurvePreferences:         append([]tls.CurveID(nil), b.curves...),
		PreferServerCipherSuites: true,
	}
}

func parseVersion(label string) (uint16, error) {
	switch strings.TrimSpace(label) {
	case "", "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unsupported tls version %q", label)
	}
}

func parseCipherSuites(names []string) ([]uint16, error) {
	if len(names) == 0 {
		names = defaultCipherSuites
	}

	lookup := make(map[string]uint16)
	for _, suite := range tls.CipherSuites() {
		lookup[suite.Name] = suite.ID
	}
	for _, suite := range tls.InsecureCipherSuites() {
		lookup[suite.Name] = suite.ID
	}

	result := make([]uint16, 0, len(names))
	seen := make(map[uint16]struct{})
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if id, ok := lookup[name]; ok {
			if isTLS13Cipher(name) {
				// TLS 1.3 cipher suites cannot be overridden via CipherSuites.
				continue
			}
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				result = append(result, id)
			}
			continue
		}
		if isTLS13Cipher(name) {
			// Accept TLS 1.3 cipher suite names silently.
			continue
		}
		return nil, fmt.Errorf("unsupported tls cipher suite %q", name)
	}

	return result, nil
}

func parseCurves(names []string) ([]tls.CurveID, error) {
	if len(names) == 0 {
		names = defaultCurves
	}

	lookup := map[string]tls.CurveID{
		"X25519":    tls.X25519,
		"CurveP256": tls.CurveP256,
		"CurveP384": tls.CurveP384,
		"CurveP521": tls.CurveP521,
	}

	result := make([]tls.CurveID, 0, len(names))
	seen := make(map[tls.CurveID]struct{})
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		curve, ok := lookup[name]
		if !ok {
			return nil, fmt.Errorf("unsupported tls curve %q", name)
		}
		if _, dup := seen[curve]; dup {
			continue
		}
		seen[curve] = struct{}{}
		result = append(result, curve)
	}
	return result, nil
}

var defaultCipherSuites = []string{
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
}

var defaultCurves = []string{"X25519", "CurveP256"}

var tls13Suites = []string{
	"TLS_AES_128_GCM_SHA256",
	"TLS_AES_256_GCM_SHA384",
	"TLS_CHACHA20_POLY1305_SHA256",
}

func isTLS13Cipher(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	idx := sort.SearchStrings(tls13Suites, name)
	return idx < len(tls13Suites) && tls13Suites[idx] == name
}

func init() {
	sort.Strings(tls13Suites)
}
