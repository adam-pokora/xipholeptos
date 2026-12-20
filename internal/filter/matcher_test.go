package filter_test

import (
	"net/url"
	"testing"

	"xipholeptos/internal/config"
	"xipholeptos/internal/filter"
)

func TestMatcherAllowURL(t *testing.T) {
	cfg := config.AllowlistConfig{
		Hosts: config.Hosts(
			"example.com",
			"api.service.local:8080",
			".example.org",
			"https://secure.example.com",
			"[::1]:8443",
		),
		HTTPPathPrefixes: []string{
			"http://service.local/api/",
		},
		Regex: []string{
			"^https?://updates\\.vendor\\.com(:\\d+)?/v[0-9]+/manifest\\.json$",
		},
	}

	matcher, err := filter.New(cfg)
	if err != nil {
		t.Fatalf("New matcher: %v", err)
	}

	testCases := []struct {
		name  string
		url   string
		allow bool
	}{
		{"exact host match", "http://example.com/home", true},
		{"host with explicit port", "http://api.service.local:8080/status", true},
		{"host different port denied", "http://api.service.local:9090/status", false},
		{"path prefix match", "http://service.local/api/v1/users", true},
		{"path prefix boundary", "http://service.local/apricot", false},
		{"suffix host match", "https://logs.example.org/data", true},
		{"scheme-specific host", "https://secure.example.com/dashboard", true},
		{"scheme-specific wrong scheme", "http://secure.example.com/dashboard", false},
		{"regex match", "https://updates.vendor.com/v2/manifest.json", true},
		{"regex miss", "https://updates.vendor.com/v2/other.json", false},
		{"ipv6 host allowed", "https://[::1]:8443/metrics", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			u := mustParseURL(t, tc.url)
			got := matcher.AllowURL(u)
			if got != tc.allow {
				t.Fatalf("AllowURL(%q)=%v want %v", tc.url, got, tc.allow)
			}
		})
	}
}

func TestMatcherAllowConnect(t *testing.T) {
	cfg := config.AllowlistConfig{
		Hosts: config.Hosts(
			"api.service.local:8443",
			"https://secure.example.com",
			".example.org",
		),
	}

	matcher, err := filter.New(cfg)
	if err != nil {
		t.Fatalf("New matcher: %v", err)
	}

	testCases := []struct {
		name      string
		authority string
		allow     bool
	}{
		{"explicit port match", "api.service.local:8443", true},
		{"explicit port mismatch", "api.service.local:443", false},
		{"default https port", "secure.example.com", true},
		{"suffix match", "logs.example.org:443", true},
		{"suffix mismatch", "logs.example.net:443", false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := matcher.AllowConnect(tc.authority)
			if got != tc.allow {
				t.Fatalf("AllowConnect(%q)=%v want %v", tc.authority, got, tc.allow)
			}
		})
	}
}

func TestMatcherAllowUnmatched(t *testing.T) {
	matcher, err := filter.New(config.AllowlistConfig{
		Hosts:     config.Hosts("example.com"),
		Unmatched: config.AllowlistUnmatchedAllow,
	})
	if err != nil {
		t.Fatalf("New matcher: %v", err)
	}
	u := mustParseURL(t, "https://unknown.example/path")
	if !matcher.AllowURL(u) {
		t.Fatal("expected unmatched URL to be allowed")
	}
	if !matcher.AllowConnect("unknown.example:443") {
		t.Fatal("expected unmatched CONNECT to be allowed")
	}
}

func TestMatcherInvalidRules(t *testing.T) {
	_, err := filter.New(config.AllowlistConfig{
		Hosts: config.Hosts(":443"),
	})
	if err == nil {
		t.Fatalf("expected error for invalid host rule")
	}

	_, err = filter.New(config.AllowlistConfig{
		HTTPPathPrefixes: []string{"ftp://example.com/path"},
	})
	if err == nil {
		t.Fatalf("expected error for invalid path prefix")
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	return u
}
