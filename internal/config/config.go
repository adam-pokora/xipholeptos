package config

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config captures the complete runtime configuration for the proxy.
type Config struct {
	Listen             ListenConfig             `yaml:"listen"`
	Allowlist          AllowlistConfig          `yaml:"allowlist"`
	HTTPS              HTTPSConfig              `yaml:"https"`
	Transport          TransportConfig          `yaml:"transport"`
	TLS                TLSConfig                `yaml:"tls"`
	Logging            LoggingConfig            `yaml:"logging"`
	Metrics            MetricsConfig            `yaml:"metrics"`
	ClientAuth         ClientAuthConfig         `yaml:"client_auth"`
	CredentialProvider CredentialProviderConfig `yaml:"credential_provider"`
	UpstreamPolicy     UpstreamPolicyConfig     `yaml:"upstream_policy"`
	Clients            []ClientConfig           `yaml:"clients"`
	Upstreams          []UpstreamConfig         `yaml:"upstreams"`
}

// ListenConfig describes the proxy's listening addresses.
type ListenConfig struct {
	Address         string `yaml:"address"`
	Port            int    `yaml:"port"`
	AdminAddress    string `yaml:"admin_address"`
	AdminPort       int    `yaml:"admin_port"`
	AdminUnixSocket string `yaml:"admin_unix_socket"`
	// AdminTLS serves the TCP admin listener over TLS; required for mtls bootstrap.
	AdminTLS AdminTLSConfig `yaml:"admin_tls"`
}

// AdminTLSConfig configures TLS (and optional client cert verification) on the admin TCP listener.
type AdminTLSConfig struct {
	CertFile     string `yaml:"cert_file"`
	KeyFile      string `yaml:"key_file"`
	ClientCAFile string `yaml:"client_ca_file"`
}

// Enabled reports whether a server certificate is configured.
func (a AdminTLSConfig) Enabled() bool {
	return a.CertFile != "" || a.KeyFile != ""
}

// AllowlistConfig defines the URL rules permitted by the proxy.
type AllowlistConfig struct {
	Hosts            []HostEntry `yaml:"hosts"`
	HTTPPathPrefixes []string    `yaml:"http_path_prefixes"`
	Regex            []string    `yaml:"regex"`
	// Unmatched is deny (default) or allow. allow forwards destinations that
	// match no rule; HTTPS CONNECT for unlisted hosts stays an opaque tunnel.
	Unmatched string `yaml:"unmatched"`
}

const (
	AllowlistUnmatchedDeny  = "deny"
	AllowlistUnmatchedAllow = "allow"
)

// AllowUnmatched reports whether destinations outside the allowlist are forwarded.
func (a AllowlistConfig) AllowUnmatched() bool {
	return strings.EqualFold(strings.TrimSpace(a.Unmatched), AllowlistUnmatchedAllow)
}

// Hostnames returns the host rule strings for allowlist matching.
func (a AllowlistConfig) Hostnames() []string {
	out := make([]string, 0, len(a.Hosts))
	for _, h := range a.Hosts {
		if h.Host != "" {
			out = append(out, h.Host)
		}
	}
	return out
}

// HTTPSConfig holds TLS interception (MITM) options.
type HTTPSConfig struct {
	MITMEnabled    bool     `yaml:"mitm_enabled"`
	MITMCACertFile string   `yaml:"mitm_ca_cert_file"`
	MITMCAKeyFile  string   `yaml:"mitm_ca_key_file"`
	LeafTTL        Duration `yaml:"leaf_ttl"`
	LeafCacheMax   int      `yaml:"leaf_cache_max"`
}

// TransportConfig configures outbound transport behaviour.
type TransportConfig struct {
	DialTimeout         Milliseconds `yaml:"dial_timeout_ms"`
	KeepAlive           Milliseconds `yaml:"keepalive_ms"`
	MaxIdleConns        int          `yaml:"max_idle_conns"`
	MaxIdleConnsPerHost int          `yaml:"max_idle_conns_per_host"`
	IdleConnTimeout     Milliseconds `yaml:"idle_conn_timeout_ms"`
}

// TLSConfig captures TLS policy for listeners and outbound dials.
type TLSConfig struct {
	MinVersion   string   `yaml:"min_version"`
	MaxVersion   string   `yaml:"max_version"`
	CipherSuites []string `yaml:"cipher_suites"`
	Curves       []string `yaml:"curves"`
}

// LoggingConfig controls log verbosity and format.
type LoggingConfig struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// MetricsConfig governs optional metrics exposure.
type MetricsConfig struct {
	Enabled bool `yaml:"enabled"`
}

type loadOptions struct {
	environment map[string]string
}

// LoadOption configures the loading behaviour.
type LoadOption func(*loadOptions)

// WithEnvironment supplies environment variables (key=value pairs as from
// os.Environ) for override processing.
func WithEnvironment(environ []string) LoadOption {
	return func(opts *loadOptions) {
		if opts.environment == nil {
			opts.environment = make(map[string]string, len(environ))
		}
		for _, entry := range environ {
			parts := strings.SplitN(entry, "=", 2)
			if len(parts) != 2 {
				continue
			}
			opts.environment[strings.ToUpper(parts[0])] = parts[1]
		}
	}
}

// Load constructs the configuration from the provided file path and optional
// overrides.
func Load(path string, opts ...LoadOption) (*Config, error) {
	options := loadOptions{}
	for _, opt := range opts {
		opt(&options)
	}

	cfg := defaultConfig()

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config file: %w", err)
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("decode config: %w", err)
		}
	}

	if err := applyEnvOverrides(cfg, options.environment); err != nil {
		return nil, err
	}

	normalize(cfg)

	if err := validate(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func defaultConfig() *Config {
	return &Config{
		Listen: ListenConfig{
			Address: "0.0.0.0",
			Port:    3128,
		},
		Transport: TransportConfig{
			DialTimeout:         Milliseconds(5 * time.Second),
			KeepAlive:           Milliseconds(30 * time.Second),
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     Milliseconds(90 * time.Second),
		},
		TLS: TLSConfig{
			MinVersion: "1.2",
			MaxVersion: "1.3",
			CipherSuites: []string{
				"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
				"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
			},
			Curves: []string{"X25519", "CurveP256"},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		HTTPS: HTTPSConfig{
			LeafTTL:      Duration(24 * time.Hour),
			LeafCacheMax: 1024,
		},
		ClientAuth:         defaultClientAuthConfig(),
		CredentialProvider: defaultCredentialProvider(),
		UpstreamPolicy:     defaultUpstreamPolicy(),
	}
}

func applyEnvOverrides(cfg *Config, env map[string]string) error {
	if len(env) == 0 {
		return nil
	}

	for key, value := range env {
		switch key {
		case "XIPHOLEPTOS_LISTEN_ADDRESS":
			cfg.Listen.Address = strings.TrimSpace(value)
		case "XIPHOLEPTOS_LISTEN_PORT":
			port, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("parse listen port: %w", err)
			}
			cfg.Listen.Port = port
		case "XIPHOLEPTOS_LISTEN_ADMIN_ADDRESS":
			cfg.Listen.AdminAddress = strings.TrimSpace(value)
		case "XIPHOLEPTOS_LISTEN_ADMIN_PORT":
			port, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("parse admin port: %w", err)
			}
			cfg.Listen.AdminPort = port
		case "XIPHOLEPTOS_LISTEN_ADMIN_UNIX_SOCKET":
			cfg.Listen.AdminUnixSocket = strings.TrimSpace(value)
		case "XIPHOLEPTOS_ALLOWLIST_HOSTS":
			hosts := splitAndTrim(value)
			cfg.Allowlist.Hosts = make([]HostEntry, 0, len(hosts))
			for _, h := range hosts {
				cfg.Allowlist.Hosts = append(cfg.Allowlist.Hosts, HostEntry{Host: h})
			}
		case "XIPHOLEPTOS_ALLOWLIST_HTTP_PATH_PREFIXES":
			cfg.Allowlist.HTTPPathPrefixes = splitAndTrim(value)
		case "XIPHOLEPTOS_ALLOWLIST_REGEX":
			cfg.Allowlist.Regex = splitAndTrim(value)
		case "XIPHOLEPTOS_HTTPS_MITM_ENABLED":
			b, err := strconv.ParseBool(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("parse https mitm enabled: %w", err)
			}
			cfg.HTTPS.MITMEnabled = b
		case "XIPHOLEPTOS_HTTPS_MITM_CA_CERT_FILE":
			cfg.HTTPS.MITMCACertFile = strings.TrimSpace(value)
		case "XIPHOLEPTOS_HTTPS_MITM_CA_KEY_FILE":
			cfg.HTTPS.MITMCAKeyFile = strings.TrimSpace(value)
		case "XIPHOLEPTOS_TRANSPORT_DIAL_TIMEOUT":
			d, err := parseDurationEnv(value)
			if err != nil {
				return fmt.Errorf("parse dial timeout: %w", err)
			}
			cfg.Transport.DialTimeout = Milliseconds(d)
		case "XIPHOLEPTOS_TRANSPORT_KEEPALIVE":
			d, err := parseDurationEnv(value)
			if err != nil {
				return fmt.Errorf("parse keepalive: %w", err)
			}
			cfg.Transport.KeepAlive = Milliseconds(d)
		case "XIPHOLEPTOS_TRANSPORT_MAX_IDLE_CONNS":
			i, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("parse max idle conns: %w", err)
			}
			cfg.Transport.MaxIdleConns = i
		case "XIPHOLEPTOS_TRANSPORT_MAX_IDLE_CONNS_PER_HOST":
			i, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("parse max idle conns per host: %w", err)
			}
			cfg.Transport.MaxIdleConnsPerHost = i
		case "XIPHOLEPTOS_TRANSPORT_IDLE_CONN_TIMEOUT":
			d, err := parseDurationEnv(value)
			if err != nil {
				return fmt.Errorf("parse idle conn timeout: %w", err)
			}
			cfg.Transport.IdleConnTimeout = Milliseconds(d)
		case "XIPHOLEPTOS_TLS_MIN_VERSION":
			cfg.TLS.MinVersion = strings.TrimSpace(value)
		case "XIPHOLEPTOS_TLS_MAX_VERSION":
			cfg.TLS.MaxVersion = strings.TrimSpace(value)
		case "XIPHOLEPTOS_TLS_CIPHER_SUITES":
			cfg.TLS.CipherSuites = splitAndTrim(value)
		case "XIPHOLEPTOS_TLS_CURVES":
			cfg.TLS.Curves = splitAndTrim(value)
		case "XIPHOLEPTOS_LOGGING_LEVEL":
			cfg.Logging.Level = strings.ToLower(strings.TrimSpace(value))
		case "XIPHOLEPTOS_LOGGING_FORMAT":
			cfg.Logging.Format = strings.ToLower(strings.TrimSpace(value))
		case "XIPHOLEPTOS_METRICS_ENABLED":
			b, err := strconv.ParseBool(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("parse metrics enabled: %w", err)
			}
			cfg.Metrics.Enabled = b
		case "XIPHOLEPTOS_CREDENTIAL_PROVIDER_BASE_URL":
			cfg.CredentialProvider.BaseURL = strings.TrimSpace(value)
		case "XIPHOLEPTOS_CREDENTIAL_PROVIDER_PATH_TEMPLATE":
			cfg.CredentialProvider.PathTemplate = strings.TrimSpace(value)
		case "XIPHOLEPTOS_CREDENTIAL_PROVIDER_TOKEN_FILE":
			cfg.CredentialProvider.Auth.TokenFile = strings.TrimSpace(value)
		case "XIPHOLEPTOS_CREDENTIAL_PROVIDER_CA_CERT_FILE":
			cfg.CredentialProvider.TLS.CACertFile = strings.TrimSpace(value)
		case "XIPHOLEPTOS_CLIENT_AUTH_ENABLED":
			b, err := strconv.ParseBool(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("parse client_auth.enabled: %w", err)
			}
			cfg.ClientAuth.Enabled = b
		}
	}

	return nil
}

func parseDurationEnv(value string) (time.Duration, error) {
	text := strings.TrimSpace(value)
	if text == "" {
		return 0, errors.New("empty duration override")
	}
	if hasDurationUnit(text) {
		d, err := time.ParseDuration(text)
		if err != nil {
			return 0, err
		}
		return d, nil
	}
	ms, err := strconv.Atoi(text)
	if err != nil {
		return 0, err
	}
	return time.Duration(ms) * time.Millisecond, nil
}

func splitAndTrim(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

func normalize(cfg *Config) {
	cfg.Listen.Address = strings.TrimSpace(cfg.Listen.Address)
	cfg.Listen.AdminAddress = strings.TrimSpace(cfg.Listen.AdminAddress)
	for i := range cfg.Allowlist.Hosts {
		cfg.Allowlist.Hosts[i].Host = strings.TrimSpace(cfg.Allowlist.Hosts[i].Host)
	}
	filtered := cfg.Allowlist.Hosts[:0]
	for _, h := range cfg.Allowlist.Hosts {
		if h.Host != "" {
			filtered = append(filtered, h)
		}
	}
	cfg.Allowlist.Hosts = filtered
	for i, p := range cfg.Allowlist.HTTPPathPrefixes {
		cfg.Allowlist.HTTPPathPrefixes[i] = strings.TrimSpace(p)
	}
	cfg.Allowlist.HTTPPathPrefixes = removeEmpty(cfg.Allowlist.HTTPPathPrefixes)
	for i, r := range cfg.Allowlist.Regex {
		cfg.Allowlist.Regex[i] = strings.TrimSpace(r)
	}
	cfg.Allowlist.Regex = removeEmpty(cfg.Allowlist.Regex)
	cfg.Allowlist.Unmatched = strings.ToLower(strings.TrimSpace(cfg.Allowlist.Unmatched))
	if cfg.Allowlist.Unmatched == "" {
		cfg.Allowlist.Unmatched = AllowlistUnmatchedDeny
	}
	for i, suite := range cfg.TLS.CipherSuites {
		cfg.TLS.CipherSuites[i] = strings.TrimSpace(suite)
	}
	cfg.TLS.CipherSuites = removeEmpty(cfg.TLS.CipherSuites)
	for i, curve := range cfg.TLS.Curves {
		cfg.TLS.Curves[i] = strings.TrimSpace(curve)
	}
	cfg.TLS.Curves = removeEmpty(cfg.TLS.Curves)
	cfg.Logging.Level = strings.ToLower(strings.TrimSpace(cfg.Logging.Level))
	cfg.Logging.Format = strings.ToLower(strings.TrimSpace(cfg.Logging.Format))
	normalizeEgress(cfg)
}

func removeEmpty(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	result := values[:0]
	for _, v := range values {
		if v != "" {
			result = append(result, v)
		}
	}
	return result
}

func validate(cfg *Config) error {
	if cfg.Listen.Port <= 0 || cfg.Listen.Port > 65535 {
		return fmt.Errorf("listen.port must be between 1 and 65535, got %d", cfg.Listen.Port)
	}
	if cfg.Listen.AdminPort < 0 || cfg.Listen.AdminPort > 65535 {
		return fmt.Errorf("listen.admin_port must be between 0 and 65535, got %d", cfg.Listen.AdminPort)
	}
	if cfg.Listen.AdminPort > 0 && cfg.Listen.AdminAddress == "" && cfg.Listen.AdminUnixSocket == "" {
		return errors.New("listen.admin_address required when admin_port is set")
	}
	switch cfg.Allowlist.Unmatched {
	case "", AllowlistUnmatchedDeny, AllowlistUnmatchedAllow:
	default:
		return fmt.Errorf("allowlist.unmatched unsupported value %q (deny, allow)", cfg.Allowlist.Unmatched)
	}
	if cfg.Allowlist.isEmpty() && !cfg.Allowlist.AllowUnmatched() {
		return errors.New("allowlist must contain at least one rule")
	}
	if err := cfg.Allowlist.validateRegex(); err != nil {
		return err
	}
	if err := validateTLSConfig(cfg.TLS); err != nil {
		return err
	}
	if err := validateEgress(cfg); err != nil {
		return err
	}
	return nil
}

func (a AllowlistConfig) isEmpty() bool {
	return len(a.Hosts) == 0 && len(a.HTTPPathPrefixes) == 0 && len(a.Regex) == 0
}

func (a AllowlistConfig) validateRegex() error {
	for _, pattern := range a.Regex {
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("invalid allowlist regex %q: %w", pattern, err)
		}
	}
	return nil
}

func validateTLSConfig(cfg TLSConfig) error {
	versions := map[string]uint16{
		"1.2": tls.VersionTLS12,
		"1.3": tls.VersionTLS13,
	}

	min, ok := versions[cfg.MinVersion]
	if !ok {
		return fmt.Errorf("unsupported tls.min_version %q", cfg.MinVersion)
	}
	max, ok := versions[cfg.MaxVersion]
	if !ok {
		return fmt.Errorf("unsupported tls.max_version %q", cfg.MaxVersion)
	}
	if min > max {
		return errors.New("tls.min_version cannot exceed tls.max_version")
	}

	knownSuites := knownCipherSuites()
	for _, suite := range cfg.CipherSuites {
		if _, ok := knownSuites[suite]; !ok {
			return fmt.Errorf("unsupported tls cipher suite %q", suite)
		}
	}

	knownCurves := knownCurves()
	for _, curve := range cfg.Curves {
		if _, ok := knownCurves[curve]; !ok {
			return fmt.Errorf("unsupported tls curve %q", curve)
		}
	}

	return nil
}

func knownCipherSuites() map[string]struct{} {
	result := make(map[string]struct{})
	for _, cs := range tls.CipherSuites() {
		result[cs.Name] = struct{}{}
	}
	for _, cs := range tls.InsecureCipherSuites() {
		result[cs.Name] = struct{}{}
	}
	// TLS 1.3 cipher suites are always enabled but we accept them for validation.
	for _, name := range []string{
		"TLS_AES_128_GCM_SHA256",
		"TLS_AES_256_GCM_SHA384",
		"TLS_CHACHA20_POLY1305_SHA256",
	} {
		result[name] = struct{}{}
	}
	return result
}

func knownCurves() map[string]struct{} {
	result := map[string]struct{}{
		"X25519":    {},
		"CurveP256": {},
		"CurveP384": {},
		"CurveP521": {},
	}
	return result
}
