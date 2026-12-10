package proxy

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"xipholeptos/internal/config"
	"xipholeptos/internal/credstore"
	"xipholeptos/internal/filter"
	"xipholeptos/internal/inject"
)

type stubFetcher struct {
	secret string
	err    error
}

func (s stubFetcher) Fetch(context.Context, credstore.Ref) (credstore.Credential, error) {
	if s.err != nil {
		return credstore.Credential{}, s.err
	}
	return credstore.Credential{Secret: s.secret}, nil
}

func injectHandler(t *testing.T, fetcher credstore.Fetcher, allowPlaintext bool) *coreHandler {
	t.Helper()
	cfg := &config.Config{
		TLS:            testTLSConfig,
		UpstreamPolicy: config.UpstreamPolicyConfig{Default: config.UpstreamPolicyPassthroughAllowlisted},
		Clients:        []config.ClientConfig{{ID: "svc", AllowedUpstreams: []string{"vendor"}}},
		Upstreams: []config.UpstreamConfig{{
			ID:         "vendor",
			Credential: config.UpstreamCredential{CredentialID: "saas/vendor"},
			Rules: []config.UpstreamRuleConfig{{
				Match:  config.UpstreamMatchConfig{URL: `.*`},
				Inject: config.UpstreamInjectConfig{Type: "bearer", AllowPlaintext: allowPlaintext},
			}},
		}},
	}
	eng, err := inject.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := filter.New(config.AllowlistConfig{Regex: []string{".*"}})
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := newForwarder(cfg, noopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	h := &coreHandler{matcher: matcher, logger: noopLogger{}, forwarder: fwd, creds: fetcher, inject: eng}
	fwd.injectApply = h.applyInject
	return h
}

func TestInjectErrorStatuses(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	cases := []struct {
		name           string
		fetcher        credstore.Fetcher
		allowPlaintext bool
		want           int
	}{
		{"plaintext refused", stubFetcher{secret: "s"}, false, http.StatusForbidden},
		{"vault unavailable", stubFetcher{err: fmt.Errorf("%w: vault status 503", credstore.ErrUnavailable)}, true, http.StatusServiceUnavailable},
		{"secret missing", stubFetcher{err: fmt.Errorf("%w: secret field missing", credstore.ErrCredential)}, true, http.StatusBadGateway},
		{"injected", stubFetcher{secret: "saas-secret"}, true, http.StatusNoContent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotAuth = ""
			h := injectHandler(t, tc.fetcher, tc.allowPlaintext)
			u, _ := url.Parse(upstream.URL + "/v1")
			req := httptest.NewRequest(http.MethodGet, u.String(), nil)
			req.URL = u
			req = req.WithContext(WithClientAuth(req.Context(), ClientAuth{ClientID: "svc"}))
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != tc.want {
				t.Fatalf("code=%d want %d body=%s", rr.Code, tc.want, rr.Body.String())
			}
			if tc.want == http.StatusNoContent && gotAuth != "Bearer saas-secret" {
				t.Fatalf("Authorization=%q", gotAuth)
			}
			if tc.want != http.StatusNoContent && gotAuth != "" {
				t.Fatalf("upstream reached on error path")
			}
		})
	}
}
