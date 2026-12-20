package proxy

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/config"
	"xipholeptos/internal/filter"
	"xipholeptos/internal/store"
)

func TestProxyAuth407MissingToken(t *testing.T) {
	handler := mustAuthHandler(t)
	u := &url.URL{Scheme: "http", Host: "example.com", Path: "/"}
	req := httptest.NewRequest(http.MethodGet, u.String(), nil)
	req.URL = u
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusProxyAuthRequired {
		t.Fatalf("code=%d", rr.Code)
	}
	if len(rr.Header()["Proxy-Authenticate"]) != 2 {
		t.Fatalf("challenges=%v", rr.Header()["Proxy-Authenticate"])
	}
}

func TestProxyAuthAcceptsBasic(t *testing.T) {
	tokens := mustTokens(t)
	tok, _, err := tokens.Issue("service-a")
	if err != nil {
		t.Fatal(err)
	}
	handler := mustAuthHandlerWith(t, tokens)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("Proxy-Authorization leaked upstream")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	req := httptest.NewRequest(http.MethodGet, upstream.URL+"/", nil)
	req.URL = u
	req.URL.Scheme = "http"
	req.URL.Host = u.Host
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("ignored:"+tok)))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func mustTokens(t *testing.T) *clienttoken.Service {
	t.Helper()
	svc, err := clienttoken.New(store.NewMemoryTokenStore(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func mustAuthHandler(t *testing.T) *coreHandler {
	t.Helper()
	return mustAuthHandlerWith(t, mustTokens(t))
}

func mustAuthHandlerWith(t *testing.T, tokens *clienttoken.Service) *coreHandler {
	t.Helper()
	matcher, err := filter.New(config.AllowlistConfig{Hosts: config.Hosts("127.0.0.1"), Regex: []string{".*"}})
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := newForwarder(&config.Config{TLS: testTLSConfig}, noopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	return &coreHandler{
		matcher:      matcher,
		logger:       noopLogger{},
		forwarder:    fwd,
		tokens:       tokens,
		authRequired: true,
	}
}
