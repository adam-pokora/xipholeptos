package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xipholeptos/internal/config"
)

func writeTemp(t *testing.T, name, contents string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	return path
}

func TestLoadMinimalAllowlist(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts:
    - example.com
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Allowlist.Hosts) != 1 || cfg.Allowlist.Hosts[0].Host != "example.com" {
		t.Fatalf("hosts=%v", cfg.Allowlist.Hosts)
	}
	if cfg.UpstreamPolicy.Default != config.UpstreamPolicyPassthroughAllowlisted {
		t.Fatalf("policy=%q", cfg.UpstreamPolicy.Default)
	}
}

func TestLoadHostEntryMITMOverride(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts:
    - example.com
    - host: payments.example
      mitm: false
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Allowlist.Hosts) != 2 {
		t.Fatalf("want 2 hosts, got %d", len(cfg.Allowlist.Hosts))
	}
	if cfg.Allowlist.Hosts[1].Host != "payments.example" {
		t.Fatalf("host=%q", cfg.Allowlist.Hosts[1].Host)
	}
	if cfg.Allowlist.Hosts[1].MITM == nil || *cfg.Allowlist.Hosts[1].MITM {
		t.Fatalf("expected mitm=false")
	}
	if cfg.Allowlist.Hosts[1].MITMEnabled(true) {
		t.Fatalf("MITMEnabled should be false")
	}
}

func TestLoadMITMRequiresCertFiles(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
https:
  mitm_enabled: true
  mitm_ca_cert_file: /missing/ca.crt
  mitm_ca_key_file: /missing/ca.key
  leaf_ttl: 1h
`)
	_, err := config.Load(path)
	if err == nil {
		t.Fatal("expected error for missing mitm ca files")
	}
}

func TestLoadMITMWithCertFiles(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "ca.crt")
	key := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(cert, []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
https:
  mitm_enabled: true
  mitm_ca_cert_file: `+cert+`
  mitm_ca_key_file: `+key+`
  leaf_ttl: 24h
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HTTPS.MITMEnabled {
		t.Fatal("mitm not enabled")
	}
	if cfg.HTTPS.LeafTTL.Duration() != 24*time.Hour {
		t.Fatalf("leaf_ttl=%v", cfg.HTTPS.LeafTTL.Duration())
	}
}

func TestRejectBodyInject(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
credential_provider:
  type: vault_kv_v2
  base_url: https://vault.example
  path_template: /v1/secret/data/{credential_id}
  auth:
    token_file: /tmp/vault.token
  secret_field: token
upstreams:
  - id: vendor
    credential:
      credential_id: saas/vendor
    rules:
      - match:
          methods: [POST]
          url: "^https://api\\.example/.*"
        inject:
          type: body
          param: token
`)
	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "body inject") {
		t.Fatalf("expected body inject rejection, got %v", err)
	}
}

func TestRejectBadCredentialID(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
credential_provider:
  base_url: https://vault.example
  path_template: /v1/secret/data/{credential_id}
  auth:
    token_file: /tmp/vault.token
  secret_field: token
upstreams:
  - id: vendor
    credential:
      credential_id: "../etc/passwd"
    rules:
      - match:
          url: "^https://api\\.example/.*"
        inject:
          type: bearer
`)
	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "..") {
		t.Fatalf("expected credential_id rejection, got %v", err)
	}
}

func TestClientAuthRequiresBootstrapAndAdmin(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
client_auth:
  enabled: true
  token:
    ttl: 5m
`)
	_, err := config.Load(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "admin") && !strings.Contains(err.Error(), "bootstrap") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestClientAuthValid(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
listen:
  admin_address: 127.0.0.1
  admin_port: 9090
allowlist:
  hosts: [example.com]
client_auth:
  enabled: true
  token:
    ttl: 5m
  bootstrap:
    - type: kubernetes_sa_jwt
      audience: xipholeptos
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.ClientAuth.Enabled {
		t.Fatal("expected enabled")
	}
	if cfg.ClientAuth.Token.TTL.Duration() != 5*time.Minute {
		t.Fatalf("ttl=%v", cfg.ClientAuth.Token.TTL.Duration())
	}
}

func TestUpstreamSecretFieldOverrideAndClientRefs(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [api.vendor.example]
credential_provider:
  base_url: https://vault.example
  path_template: /v1/secret/data/{credential_id}
  auth:
    token_file: /etc/xipholeptos/vault.token
  secret_field: token
clients:
  - id: service-a
    allowed_upstreams: [vendor-api]
upstreams:
  - id: vendor-api
    credential:
      credential_id: saas/vendor-api
      secret_field: api_key
    rules:
      - match:
          methods: [GET]
          url: "^https://api\\.vendor\\.example/v1/.*"
        inject:
          type: static
          header: X-Api-Key
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upstreams[0].Credential.SecretField != "api_key" {
		t.Fatalf("secret_field=%q", cfg.Upstreams[0].Credential.SecretField)
	}
	if cfg.Clients[0].AllowedUpstreams[0] != "vendor-api" {
		t.Fatalf("clients=%v", cfg.Clients)
	}
}

func TestUnknownUpstreamRef(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
clients:
  - id: service-a
    allowed_upstreams: [missing]
`)
	_, err := config.Load(path)
	if err == nil || !strings.Contains(err.Error(), "unknown upstream") {
		t.Fatalf("expected unknown upstream error, got %v", err)
	}
}

func TestEnvOverridesCredentialProvider(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
`)
	cfg, err := config.Load(path, config.WithEnvironment([]string{
		"XIPHOLEPTOS_CREDENTIAL_PROVIDER_BASE_URL=https://vault.example",
		"XIPHOLEPTOS_CREDENTIAL_PROVIDER_PATH_TEMPLATE=/v1/secret/data/{credential_id}",
		"XIPHOLEPTOS_CREDENTIAL_PROVIDER_TOKEN_FILE=/run/secrets/vault.token",
		"XIPHOLEPTOS_HTTPS_MITM_CA_CERT_FILE=/etc/mitm.crt",
	}))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CredentialProvider.BaseURL != "https://vault.example" {
		t.Fatalf("base_url=%q", cfg.CredentialProvider.BaseURL)
	}
	if cfg.CredentialProvider.Auth.TokenFile != "/run/secrets/vault.token" {
		t.Fatalf("token_file=%q", cfg.CredentialProvider.Auth.TokenFile)
	}
	if cfg.HTTPS.MITMCACertFile != "/etc/mitm.crt" {
		t.Fatalf("mitm ca=%q", cfg.HTTPS.MITMCACertFile)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	cfg, err := config.Load("../../config.example.yaml")
	if err != nil {
		t.Fatalf("example config: %v", err)
	}
	if cfg.Listen.Port != 3128 {
		t.Fatalf("port=%d", cfg.Listen.Port)
	}
	// credential_provider left empty in example — should not require token_file
	if cfg.CredentialProvider.BaseURL != "" {
		t.Fatalf("expected empty base_url in example")
	}
}

func TestDenyUnmatchedPolicy(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
upstream_policy:
  default: deny_unmatched
`)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.UpstreamPolicy.Default != config.UpstreamPolicyDenyUnmatched {
		t.Fatalf("policy=%q", cfg.UpstreamPolicy.Default)
	}
}

func TestInvalidUpstreamPolicy(t *testing.T) {
	path := writeTemp(t, "cfg.yaml", `
allowlist:
  hosts: [example.com]
upstream_policy:
  default: something_else
`)
	_, err := config.Load(path)
	if err == nil {
		t.Fatal("expected error")
	}
}
