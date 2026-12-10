package logging_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"xipholeptos/internal/logging"
)

func TestRedactHeaders(t *testing.T) {
	h := make(http.Header)
	h.Set("Authorization", "Bearer secret")
	h.Set("X-Vault-Token", "hvs.abc")
	h.Set("X-Custom", "keep")
	h.Set("X-Api-Key", "key")
	out := logging.RedactHeaders(h, "X-Custom-Secret")
	if out.Get("Authorization") != "[REDACTED]" {
		t.Fatalf("Authorization=%q", out.Get("Authorization"))
	}
	if out.Get("X-Vault-Token") != "[REDACTED]" {
		t.Fatalf("vault=%q", out.Get("X-Vault-Token"))
	}
	if out.Get("X-Custom") != "keep" {
		t.Fatalf("custom=%q", out.Get("X-Custom"))
	}
	if out.Get("X-Api-Key") != "[REDACTED]" {
		t.Fatalf("api-key=%q", out.Get("X-Api-Key"))
	}
	// original untouched
	if h.Get("Authorization") != "Bearer secret" {
		t.Fatal("mutated input")
	}
}

func TestRedactURL(t *testing.T) {
	u, _ := url.Parse("https://api.example/v1?access_token=sekrit&q=1")
	out := logging.RedactURL(u)
	if !strings.Contains(out.RawQuery, "access_token=%5BREDACTED%5D") && out.Query().Get("access_token") != "[REDACTED]" {
		t.Fatalf("query=%q", out.RawQuery)
	}
	if out.Query().Get("q") != "1" {
		t.Fatalf("q lost")
	}
	if u.Query().Get("access_token") != "sekrit" {
		t.Fatal("mutated input url")
	}
}

func TestRedactString(t *testing.T) {
	in := "got token xip_abcDEF123 and done"
	out := logging.RedactString(in)
	if strings.Contains(out, "abcDEF123") || !strings.Contains(out, "xip_[REDACTED]") {
		t.Fatalf("out=%q", out)
	}
}
