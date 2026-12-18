package inject_test

import (
	"errors"
	"net/http"
	"net/url"
	"testing"

	"xipholeptos/internal/config"
	"xipholeptos/internal/inject"
)

func TestMatchAndApply(t *testing.T) {
	cfg := &config.Config{
		UpstreamPolicy: config.UpstreamPolicyConfig{Default: config.UpstreamPolicyPassthroughAllowlisted},
		Clients: []config.ClientConfig{{
			ID:               "svc",
			AllowedUpstreams: []string{"vendor"},
		}},
		Upstreams: []config.UpstreamConfig{{
			ID: "vendor",
			Credential: config.UpstreamCredential{
				CredentialID: "saas/vendor",
				SecretField:  "api_key",
			},
			Rules: []config.UpstreamRuleConfig{{
				Match: config.UpstreamMatchConfig{
					Methods: []string{"GET"},
					URL:     `^https://api\.example/v1/.*`,
				},
				Inject: config.UpstreamInjectConfig{
					Type:          "bearer",
					Header:        "Authorization",
					StripIncoming: true,
				},
			}},
		}},
	}
	eng, err := inject.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://api.example/v1/items")
	res, err := eng.Match("svc", http.MethodGet, u)
	if err != nil || !res.Matched || res.SecretField != "api_key" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
	req.Header.Set("Authorization", "Bearer client")
	if err := inject.Apply(req, res.Inject, "saas-secret"); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer saas-secret" {
		t.Fatalf("Authorization=%q", got)
	}

	req2, _ := http.NewRequest(http.MethodGet, "https://api.example/v1/q", nil)
	if err := inject.Apply(req2, config.UpstreamInjectConfig{Type: "query", Param: "access_token"}, "tok"); err != nil {
		t.Fatal(err)
	}
	if req2.URL.Query().Get("access_token") != "tok" {
		t.Fatalf("query=%s", req2.URL.RawQuery)
	}
}

func vendorConfig(policy config.UpstreamPolicyMode, allowPlaintext bool) *config.Config {
	return &config.Config{
		UpstreamPolicy: config.UpstreamPolicyConfig{Default: policy},
		Clients:        []config.ClientConfig{{ID: "svc", AllowedUpstreams: []string{"vendor"}}},
		Upstreams: []config.UpstreamConfig{{
			ID:         "vendor",
			Credential: config.UpstreamCredential{CredentialID: "saas/vendor"},
			Rules: []config.UpstreamRuleConfig{{
				Match:  config.UpstreamMatchConfig{URL: `^https?://api\.example/.*`},
				Inject: config.UpstreamInjectConfig{Type: "bearer", AllowPlaintext: allowPlaintext},
			}},
		}},
	}
}

func TestUnlistedClientGetsNoUpstreams(t *testing.T) {
	u, _ := url.Parse("https://api.example/v1")

	eng, err := inject.New(vendorConfig(config.UpstreamPolicyPassthroughAllowlisted, false))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"stranger", ""} {
		res, err := eng.Match(id, http.MethodGet, u)
		if err != nil || res.Matched {
			t.Fatalf("client %q: res=%+v err=%v; want unmatched passthrough", id, res, err)
		}
	}

	eng, err = inject.New(vendorConfig(config.UpstreamPolicyDenyUnmatched, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Match("stranger", http.MethodGet, u); !errors.Is(err, inject.ErrPolicyDenied) {
		t.Fatalf("err=%v want ErrPolicyDenied", err)
	}
}

func TestPlaintextInjectRefusedUnlessAllowed(t *testing.T) {
	u, _ := url.Parse("http://api.example/v1")

	eng, err := inject.New(vendorConfig(config.UpstreamPolicyPassthroughAllowlisted, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Match("svc", http.MethodGet, u); !errors.Is(err, inject.ErrPolicyDenied) {
		t.Fatalf("err=%v want ErrPolicyDenied", err)
	}

	eng, err = inject.New(vendorConfig(config.UpstreamPolicyPassthroughAllowlisted, true))
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Match("svc", http.MethodGet, u)
	if err != nil || !res.Matched {
		t.Fatalf("res=%+v err=%v; want match with allow_plaintext", res, err)
	}
}

func TestMatchAppRoleCredential(t *testing.T) {
	cfg := &config.Config{
		UpstreamPolicy: config.UpstreamPolicyConfig{Default: config.UpstreamPolicyPassthroughAllowlisted},
		Clients:        []config.ClientConfig{{ID: "svc", AllowedUpstreams: []string{"vault"}}},
		Upstreams: []config.UpstreamConfig{{
			ID: "vault",
			Credential: config.UpstreamCredential{
				CredentialID: "saas/vault",
				Mode:         config.CredentialModeAppRole,
			},
			Rules: []config.UpstreamRuleConfig{{
				Match:  config.UpstreamMatchConfig{URL: `^https://vault\.example/.*`},
				Inject: config.UpstreamInjectConfig{Type: "static", Header: "X-Vault-Token", StripIncoming: true},
			}},
		}},
	}
	eng, err := inject.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://vault.example/v1/sys/health")
	res, err := eng.Match("svc", http.MethodGet, u)
	if err != nil || !res.Matched {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if res.Mode != config.CredentialModeAppRole || res.RoleIDField != "role_id" || res.SecretIDField != "secret_id" || res.AppRoleMount != "approle" {
		t.Fatalf("approle fields=%+v", res)
	}
}

func TestDenyUnmatched(t *testing.T) {
	cfg := &config.Config{
		UpstreamPolicy: config.UpstreamPolicyConfig{Default: config.UpstreamPolicyDenyUnmatched},
		Upstreams: []config.UpstreamConfig{{
			ID:         "vendor",
			Credential: config.UpstreamCredential{CredentialID: "x"},
			Rules: []config.UpstreamRuleConfig{{
				Match:  config.UpstreamMatchConfig{URL: `^https://other/.*`},
				Inject: config.UpstreamInjectConfig{Type: "static", Header: "X-Api-Key"},
			}},
		}},
	}
	eng, err := inject.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://api.example/v1")
	_, err = eng.Match("svc", http.MethodGet, u)
	if err == nil {
		t.Fatal("expected deny")
	}
}
