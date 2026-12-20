package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// UpstreamPolicyMode controls behavior when no inject rule matches.
type UpstreamPolicyMode string

const (
	UpstreamPolicyPassthroughAllowlisted UpstreamPolicyMode = "passthrough_allowlisted"
	UpstreamPolicyDenyUnmatched          UpstreamPolicyMode = "deny_unmatched"
	UpstreamPolicyRequireUpstreamRule    UpstreamPolicyMode = "require_upstream_rule"
)

// ClientAuthConfig configures short-lived client token issuance and proxy validation.
type ClientAuthConfig struct {
	Enabled   bool                  `yaml:"enabled"`
	Token     ClientTokenConfig     `yaml:"token"`
	Bootstrap []BootstrapAuthConfig `yaml:"bootstrap"`
}

// ClientTokenConfig configures opaque xip_ token lifetime. Tokens are always
// presented in Proxy-Authorization (Bearer, or Basic with the token as password).
type ClientTokenConfig struct {
	TTL Duration `yaml:"ttl"`
}

// BootstrapAuthConfig selects a BootstrapAuthenticator backend.
type BootstrapAuthConfig struct {
	Type     string `yaml:"type"` // kubernetes_sa_jwt | mtls | unix_peercred
	Audience string `yaml:"audience"`
	Issuer   string `yaml:"issuer"`
	JWKSURL  string `yaml:"jwks_url"`
	// JWKSCAFile optionally pins the CA for jwks_url (e.g. the cluster CA).
	JWKSCAFile string `yaml:"jwks_ca_file"`
	// JWKSTokenFile optionally supplies a bearer token for fetching jwks_url.
	JWKSTokenFile string `yaml:"jwks_token_file"`
	// Mapping for mtls: "cn" or "spiffe" (SPIFFE URI SAN).
	IdentityField string `yaml:"identity_field"`
}

// CredentialProviderConfig configures the pluggable secret backend (pca-vault KV v2).
type CredentialProviderConfig struct {
	Type           string                `yaml:"type"`
	BaseURL        string                `yaml:"base_url"`
	PathTemplate   string                `yaml:"path_template"`
	Auth           CredentialAuthConfig  `yaml:"auth"`
	TLS            CredentialTLSConfig   `yaml:"tls"`
	Timeout        Milliseconds          `yaml:"timeout_ms"`
	SecretField    string                `yaml:"secret_field"`
	ExpiresAtField string                `yaml:"expires_at_field"`
	Cache          CredentialCacheConfig `yaml:"cache"`
	RenewSelf      bool                  `yaml:"renew_self"`
}

// CredentialAuthConfig holds Vault token presentation settings.
type CredentialAuthConfig struct {
	Header    string `yaml:"header"`
	TokenFile string `yaml:"token_file"`
}

// CredentialTLSConfig is optional TLS / transport mTLS for the credential provider.
type CredentialTLSConfig struct {
	CACertFile     string `yaml:"ca_cert_file"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

// CredentialCacheConfig tunes in-process credential caching.
type CredentialCacheConfig struct {
	DefaultTTL  Duration `yaml:"default_ttl"`
	RefreshSkew Duration `yaml:"refresh_skew"`
	MaxEntries  int      `yaml:"max_entries"`
}

// UpstreamPolicyConfig is the global default for unmatched inject rules.
type UpstreamPolicyConfig struct {
	Default UpstreamPolicyMode `yaml:"default"`
}

// ClientConfig binds a client_id to allowed upstreams and optional policy override.
type ClientConfig struct {
	ID               string             `yaml:"id"`
	AllowedUpstreams []string           `yaml:"allowed_upstreams"`
	UpstreamPolicy   UpstreamPolicyMode `yaml:"upstream_policy"`
}

// UpstreamConfig describes credential + inject rules for a destination family.
type UpstreamConfig struct {
	ID         string               `yaml:"id"`
	Credential UpstreamCredential   `yaml:"credential"`
	Rules      []UpstreamRuleConfig `yaml:"rules"`
}

// CredentialMode selects how an upstream secret is turned into an inject value.
type CredentialMode string

const (
	// CredentialModeKVField injects a KV field as stored (default).
	CredentialModeKVField CredentialMode = "kv_field"
	// CredentialModeAppRole reads AppRole credentials from KV, logs into the
	// destination Vault, and injects the minted short-lived token.
	CredentialModeAppRole CredentialMode = "approle"
)

// UpstreamCredential identifies the secret in the credential provider.
type UpstreamCredential struct {
	CredentialID string `yaml:"credential_id"`
	SecretField  string `yaml:"secret_field"` // optional override of provider default
	TenantID     string `yaml:"tenant_id"`
	// Mode is kv_field (default) or approle.
	Mode CredentialMode `yaml:"mode"`
	// RoleIDField and SecretIDField name the KV keys used when mode is approle.
	RoleIDField   string `yaml:"role_id_field"`
	SecretIDField string `yaml:"secret_id_field"`
	// AppRoleMount is the Vault auth mount used for login (default approle).
	AppRoleMount string `yaml:"approle_mount"`
}

// NormalizedMode returns the credential mode, defaulting empty to kv_field.
func (c UpstreamCredential) NormalizedMode() CredentialMode {
	mode := CredentialMode(strings.ToLower(strings.TrimSpace(string(c.Mode))))
	if mode == "" {
		return CredentialModeKVField
	}
	return mode
}

// AppRoleDefaults fills empty AppRole field and mount names.
func (c UpstreamCredential) AppRoleDefaults() (roleField, secretField, mount string) {
	roleField = strings.TrimSpace(c.RoleIDField)
	if roleField == "" {
		roleField = "role_id"
	}
	secretField = strings.TrimSpace(c.SecretIDField)
	if secretField == "" {
		secretField = "secret_id"
	}
	mount = strings.TrimSpace(c.AppRoleMount)
	if mount == "" {
		mount = "approle"
	}
	return roleField, secretField, mount
}

// UpstreamRuleConfig matches method+URL and applies an inject action.
type UpstreamRuleConfig struct {
	Match  UpstreamMatchConfig  `yaml:"match"`
	Inject UpstreamInjectConfig `yaml:"inject"`
}

// UpstreamMatchConfig selects requests by method and URL regex.
type UpstreamMatchConfig struct {
	Methods []string `yaml:"methods"`
	URL     string   `yaml:"url"`
}

// UpstreamInjectConfig describes v1 inject styles (bearer | static | query).
type UpstreamInjectConfig struct {
	Type          string `yaml:"type"`
	Header        string `yaml:"header"`
	Param         string `yaml:"param"`
	StripIncoming bool   `yaml:"strip_incoming"`
	// AllowPlaintext permits injecting into http:// requests; otherwise such requests are refused.
	AllowPlaintext bool `yaml:"allow_plaintext"`
}

func defaultClientAuthConfig() ClientAuthConfig {
	return ClientAuthConfig{
		Token: ClientTokenConfig{
			TTL: Duration(5 * time.Minute),
		},
	}
}

func defaultCredentialProvider() CredentialProviderConfig {
	return CredentialProviderConfig{
		Type:           "vault_kv_v2",
		Auth:           CredentialAuthConfig{Header: "X-Vault-Token"},
		SecretField:    "token",
		ExpiresAtField: "expires_at",
		Timeout:        Milliseconds(5 * time.Second),
		Cache: CredentialCacheConfig{
			DefaultTTL:  Duration(15 * time.Minute),
			RefreshSkew: Duration(1 * time.Minute),
			MaxEntries:  256,
		},
	}
}

func defaultUpstreamPolicy() UpstreamPolicyConfig {
	return UpstreamPolicyConfig{Default: UpstreamPolicyPassthroughAllowlisted}
}

func validateEgress(cfg *Config) error {
	if cfg.ClientAuth.Enabled {
		hasAdminTCP := cfg.Listen.AdminPort > 0 && strings.TrimSpace(cfg.Listen.AdminAddress) != ""
		hasAdminUnix := strings.TrimSpace(cfg.Listen.AdminUnixSocket) != ""
		if !hasAdminTCP && !hasAdminUnix {
			return fmt.Errorf("client_auth.enabled requires listen.admin_address/admin_port or listen.admin_unix_socket")
		}
		if cfg.ClientAuth.Token.TTL.Duration() <= 0 {
			return fmt.Errorf("client_auth.token.ttl must be > 0")
		}
		if len(cfg.ClientAuth.Bootstrap) == 0 {
			return fmt.Errorf("client_auth.enabled requires at least one bootstrap authenticator")
		}
		for i, b := range cfg.ClientAuth.Bootstrap {
			if err := validateBootstrap(b, cfg.Listen, hasAdminTCP, hasAdminUnix); err != nil {
				return fmt.Errorf("client_auth.bootstrap[%d]: %w", i, err)
			}
		}
	}
	if err := validateAdminTLS(cfg.Listen.AdminTLS); err != nil {
		return err
	}

	if cfg.HTTPS.MITMEnabled {
		if cfg.HTTPS.MITMCACertFile == "" || cfg.HTTPS.MITMCAKeyFile == "" {
			return fmt.Errorf("https.mitm_enabled requires mitm_ca_cert_file and mitm_ca_key_file")
		}
		if cfg.HTTPS.LeafTTL.Duration() <= 0 {
			return fmt.Errorf("https.leaf_ttl must be > 0 when mitm_enabled")
		}
		for _, path := range []string{cfg.HTTPS.MITMCACertFile, cfg.HTTPS.MITMCAKeyFile} {
			if _, err := os.Stat(path); err != nil {
				return fmt.Errorf("https mitm ca file %q: %w", path, err)
			}
		}
	}

	policy := cfg.UpstreamPolicy.Default
	if policy == "" {
		cfg.UpstreamPolicy.Default = UpstreamPolicyPassthroughAllowlisted
		policy = cfg.UpstreamPolicy.Default
	}
	if !validUpstreamPolicy(policy) {
		return fmt.Errorf("upstream_policy.default unsupported value %q", policy)
	}

	upstreamIDs := make(map[string]struct{}, len(cfg.Upstreams))
	needsProvider := false
	for i, up := range cfg.Upstreams {
		id := strings.TrimSpace(up.ID)
		if id == "" {
			return fmt.Errorf("upstreams[%d].id is required", i)
		}
		if _, dup := upstreamIDs[id]; dup {
			return fmt.Errorf("duplicate upstream id %q", id)
		}
		upstreamIDs[id] = struct{}{}
		if strings.TrimSpace(up.Credential.CredentialID) == "" {
			return fmt.Errorf("upstreams[%d].credential.credential_id is required", i)
		}
		if err := validateCredentialID(up.Credential.CredentialID); err != nil {
			return fmt.Errorf("upstreams[%d].credential.credential_id: %w", i, err)
		}
		if up.Credential.TenantID != "" {
			if err := validateCredentialID(up.Credential.TenantID); err != nil {
				return fmt.Errorf("upstreams[%d].credential.tenant_id: %w", i, err)
			}
		}
		if err := validateCredentialMode(up.Credential); err != nil {
			return fmt.Errorf("upstreams[%d].credential: %w", i, err)
		}
		needsProvider = true
		for j, rule := range up.Rules {
			if strings.TrimSpace(rule.Match.URL) == "" {
				return fmt.Errorf("upstreams[%d].rules[%d].match.url is required", i, j)
			}
			if _, err := regexp.Compile(rule.Match.URL); err != nil {
				return fmt.Errorf("upstreams[%d].rules[%d].match.url: %w", i, j, err)
			}
			if err := validateInject(rule.Inject); err != nil {
				return fmt.Errorf("upstreams[%d].rules[%d].inject: %w", i, j, err)
			}
		}
	}

	for i, client := range cfg.Clients {
		if strings.TrimSpace(client.ID) == "" {
			return fmt.Errorf("clients[%d].id is required", i)
		}
		if client.UpstreamPolicy != "" && !validUpstreamPolicy(client.UpstreamPolicy) {
			return fmt.Errorf("clients[%d].upstream_policy unsupported value %q", i, client.UpstreamPolicy)
		}
		for _, upID := range client.AllowedUpstreams {
			if _, ok := upstreamIDs[upID]; !ok {
				return fmt.Errorf("clients[%d].allowed_upstreams references unknown upstream %q", i, upID)
			}
		}
	}

	// Validate provider when upstreams need credentials, or when base_url is explicitly set.
	if needsProvider || strings.TrimSpace(cfg.CredentialProvider.BaseURL) != "" {
		if err := validateCredentialProvider(cfg.CredentialProvider); err != nil {
			return err
		}
	}

	return nil
}

func validateBootstrap(b BootstrapAuthConfig, listen ListenConfig, hasAdminTCP, hasAdminUnix bool) error {
	switch strings.ToLower(strings.TrimSpace(b.Type)) {
	case "kubernetes_sa_jwt":
		if b.Issuer == "" || b.Audience == "" || b.JWKSURL == "" {
			return fmt.Errorf("kubernetes_sa_jwt requires issuer, audience and jwks_url")
		}
		u, err := url.Parse(b.JWKSURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("kubernetes_sa_jwt jwks_url must be an https URL")
		}
		for _, path := range []string{b.JWKSCAFile, b.JWKSTokenFile} {
			if path == "" {
				continue
			}
			if _, err := os.Stat(path); err != nil {
				return fmt.Errorf("kubernetes_sa_jwt file %q: %w", path, err)
			}
		}
	case "mtls":
		if !hasAdminTCP {
			return fmt.Errorf("mtls requires the TCP admin listener (listen.admin_address/admin_port)")
		}
		if !listen.AdminTLS.Enabled() || listen.AdminTLS.ClientCAFile == "" {
			return fmt.Errorf("mtls requires listen.admin_tls.cert_file, key_file and client_ca_file")
		}
		switch strings.ToLower(strings.TrimSpace(b.IdentityField)) {
		case "", "cn", "spiffe":
		default:
			return fmt.Errorf("mtls identity_field must be cn or spiffe, got %q", b.IdentityField)
		}
	case "unix_peercred":
		if !hasAdminUnix {
			return fmt.Errorf("unix_peercred requires listen.admin_unix_socket")
		}
	default:
		return fmt.Errorf("unsupported type %q", b.Type)
	}
	return nil
}

func validateAdminTLS(t AdminTLSConfig) error {
	if !t.Enabled() {
		if t.ClientCAFile != "" {
			return fmt.Errorf("listen.admin_tls.client_ca_file requires cert_file and key_file")
		}
		return nil
	}
	if t.CertFile == "" || t.KeyFile == "" {
		return fmt.Errorf("listen.admin_tls requires both cert_file and key_file")
	}
	for _, path := range []string{t.CertFile, t.KeyFile, t.ClientCAFile} {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("listen.admin_tls file %q: %w", path, err)
		}
	}
	return nil
}

func validateCredentialMode(c UpstreamCredential) error {
	switch c.NormalizedMode() {
	case CredentialModeKVField:
		return nil
	case CredentialModeAppRole:
		roleField, secretField, mount := c.AppRoleDefaults()
		if roleField == "" || secretField == "" {
			return fmt.Errorf("approle field names must be non-empty")
		}
		if err := validateCredentialID(mount); err != nil {
			return fmt.Errorf("approle_mount: %w", err)
		}
		if strings.Contains(mount, "/") {
			return fmt.Errorf("approle_mount must be a single path segment")
		}
		return nil
	default:
		return fmt.Errorf("unsupported mode %q (kv_field, approle)", c.Mode)
	}
}

func validUpstreamPolicy(mode UpstreamPolicyMode) bool {
	switch mode {
	case UpstreamPolicyPassthroughAllowlisted, UpstreamPolicyDenyUnmatched, UpstreamPolicyRequireUpstreamRule:
		return true
	default:
		return false
	}
}

func validateInject(inj UpstreamInjectConfig) error {
	t := strings.ToLower(strings.TrimSpace(inj.Type))
	switch t {
	case "bearer":
		if strings.TrimSpace(inj.Header) == "" {
			inj.Header = "Authorization"
		}
		return nil
	case "static":
		if strings.TrimSpace(inj.Header) == "" {
			return fmt.Errorf("static inject requires header")
		}
		return nil
	case "query":
		if strings.TrimSpace(inj.Param) == "" {
			return fmt.Errorf("query inject requires param")
		}
		return nil
	case "body":
		return fmt.Errorf("body inject is not supported in v1 (deferred: size cap, Content-Length, chunked TE, Content-Encoding)")
	case "":
		return fmt.Errorf("type is required")
	default:
		return fmt.Errorf("unsupported type %q (v1: bearer, static, query)", inj.Type)
	}
}

func validateCredentialProvider(p CredentialProviderConfig) error {
	typ := strings.TrimSpace(p.Type)
	if typ == "" {
		typ = "vault_kv_v2"
	}
	if typ != "vault_kv_v2" {
		return fmt.Errorf("credential_provider.type unsupported %q", p.Type)
	}
	if strings.TrimSpace(p.BaseURL) == "" {
		return fmt.Errorf("credential_provider.base_url is required")
	}
	if _, err := url.Parse(p.BaseURL); err != nil {
		return fmt.Errorf("credential_provider.base_url: %w", err)
	}
	if strings.TrimSpace(p.PathTemplate) == "" {
		return fmt.Errorf("credential_provider.path_template is required")
	}
	if !strings.Contains(p.PathTemplate, "{credential_id}") {
		return fmt.Errorf("credential_provider.path_template must contain {credential_id}")
	}
	header := strings.TrimSpace(p.Auth.Header)
	if header == "" {
		header = "X-Vault-Token"
	}
	if !strings.EqualFold(header, "X-Vault-Token") {
		return fmt.Errorf("credential_provider.auth.header must be X-Vault-Token for vault_kv_v2")
	}
	if strings.TrimSpace(p.Auth.TokenFile) == "" {
		return fmt.Errorf("credential_provider.auth.token_file is required")
	}
	if strings.TrimSpace(p.SecretField) == "" {
		return fmt.Errorf("credential_provider.secret_field is required")
	}
	if p.Cache.MaxEntries < 0 {
		return fmt.Errorf("credential_provider.cache.max_entries must be >= 0")
	}
	return nil
}

// validateCredentialID rejects path traversal and query/fragment markers used in templates.
func validateCredentialID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("empty id")
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, "?#") {
		return fmt.Errorf("must not contain '..', '?', or '#'")
	}
	return nil
}

func normalizeEgress(cfg *Config) {
	cfg.HTTPS.MITMCACertFile = strings.TrimSpace(cfg.HTTPS.MITMCACertFile)
	cfg.HTTPS.MITMCAKeyFile = strings.TrimSpace(cfg.HTTPS.MITMCAKeyFile)
	cfg.Listen.AdminUnixSocket = strings.TrimSpace(cfg.Listen.AdminUnixSocket)
	cfg.Listen.AdminTLS.CertFile = strings.TrimSpace(cfg.Listen.AdminTLS.CertFile)
	cfg.Listen.AdminTLS.KeyFile = strings.TrimSpace(cfg.Listen.AdminTLS.KeyFile)
	cfg.Listen.AdminTLS.ClientCAFile = strings.TrimSpace(cfg.Listen.AdminTLS.ClientCAFile)
	for i := range cfg.ClientAuth.Bootstrap {
		b := &cfg.ClientAuth.Bootstrap[i]
		b.Type = strings.ToLower(strings.TrimSpace(b.Type))
		b.Audience = strings.TrimSpace(b.Audience)
		b.Issuer = strings.TrimSpace(b.Issuer)
		b.JWKSURL = strings.TrimSpace(b.JWKSURL)
		b.JWKSCAFile = strings.TrimSpace(b.JWKSCAFile)
		b.JWKSTokenFile = strings.TrimSpace(b.JWKSTokenFile)
	}

	cfg.CredentialProvider.Type = strings.TrimSpace(cfg.CredentialProvider.Type)
	cfg.CredentialProvider.BaseURL = strings.TrimSpace(cfg.CredentialProvider.BaseURL)
	cfg.CredentialProvider.PathTemplate = strings.TrimSpace(cfg.CredentialProvider.PathTemplate)
	cfg.CredentialProvider.Auth.Header = strings.TrimSpace(cfg.CredentialProvider.Auth.Header)
	cfg.CredentialProvider.Auth.TokenFile = strings.TrimSpace(cfg.CredentialProvider.Auth.TokenFile)
	cfg.CredentialProvider.SecretField = strings.TrimSpace(cfg.CredentialProvider.SecretField)
	cfg.CredentialProvider.ExpiresAtField = strings.TrimSpace(cfg.CredentialProvider.ExpiresAtField)

	if cfg.UpstreamPolicy.Default == "" {
		cfg.UpstreamPolicy.Default = UpstreamPolicyPassthroughAllowlisted
	}

	for i := range cfg.Clients {
		cfg.Clients[i].ID = strings.TrimSpace(cfg.Clients[i].ID)
		for j, u := range cfg.Clients[i].AllowedUpstreams {
			cfg.Clients[i].AllowedUpstreams[j] = strings.TrimSpace(u)
		}
		cfg.Clients[i].AllowedUpstreams = removeEmpty(cfg.Clients[i].AllowedUpstreams)
	}
	for i := range cfg.Upstreams {
		cfg.Upstreams[i].ID = strings.TrimSpace(cfg.Upstreams[i].ID)
		cfg.Upstreams[i].Credential.CredentialID = strings.TrimSpace(cfg.Upstreams[i].Credential.CredentialID)
		cfg.Upstreams[i].Credential.SecretField = strings.TrimSpace(cfg.Upstreams[i].Credential.SecretField)
		cfg.Upstreams[i].Credential.TenantID = strings.TrimSpace(cfg.Upstreams[i].Credential.TenantID)
		cfg.Upstreams[i].Credential.Mode = cfg.Upstreams[i].Credential.NormalizedMode()
		roleField, secretField, mount := cfg.Upstreams[i].Credential.AppRoleDefaults()
		cfg.Upstreams[i].Credential.RoleIDField = roleField
		cfg.Upstreams[i].Credential.SecretIDField = secretField
		cfg.Upstreams[i].Credential.AppRoleMount = mount
		for j := range cfg.Upstreams[i].Rules {
			cfg.Upstreams[i].Rules[j].Match.URL = strings.TrimSpace(cfg.Upstreams[i].Rules[j].Match.URL)
			cfg.Upstreams[i].Rules[j].Inject.Type = strings.ToLower(strings.TrimSpace(cfg.Upstreams[i].Rules[j].Inject.Type))
			cfg.Upstreams[i].Rules[j].Inject.Header = strings.TrimSpace(cfg.Upstreams[i].Rules[j].Inject.Header)
			cfg.Upstreams[i].Rules[j].Inject.Param = strings.TrimSpace(cfg.Upstreams[i].Rules[j].Inject.Param)
			for k, m := range cfg.Upstreams[i].Rules[j].Match.Methods {
				cfg.Upstreams[i].Rules[j].Match.Methods[k] = strings.ToUpper(strings.TrimSpace(m))
			}
			cfg.Upstreams[i].Rules[j].Match.Methods = removeEmpty(cfg.Upstreams[i].Rules[j].Match.Methods)
		}
	}
}
