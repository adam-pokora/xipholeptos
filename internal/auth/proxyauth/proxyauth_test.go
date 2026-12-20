package proxyauth_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xipholeptos/internal/auth/proxyauth"
)

func TestExtractBearerAndBasic(t *testing.T) {
	token := "xip_abcdefghijklmnopqrstuvwx"
	h := make(http.Header)
	h.Set("Proxy-Authorization", "Bearer "+token)
	got, ok := proxyauth.ExtractToken(h)
	if !ok || got != token {
		t.Fatalf("bearer got %q ok=%v", got, ok)
	}

	h = make(http.Header)
	basic := base64.StdEncoding.EncodeToString([]byte("anyuser:" + token))
	h.Set("Proxy-Authorization", "Basic "+basic)
	got, ok = proxyauth.ExtractToken(h)
	if !ok || got != token {
		t.Fatalf("basic got %q ok=%v", got, ok)
	}
}

func TestExtractRejectsNonXipBasicPassword(t *testing.T) {
	h := make(http.Header)
	basic := base64.StdEncoding.EncodeToString([]byte("user:password"))
	h.Set("Proxy-Authorization", "Basic "+basic)
	if _, ok := proxyauth.ExtractToken(h); ok {
		t.Fatal("expected reject")
	}
}

func TestWriteUnauthorizedChallenges(t *testing.T) {
	rr := httptest.NewRecorder()
	proxyauth.WriteUnauthorized(rr, "")
	if rr.Code != http.StatusProxyAuthRequired {
		t.Fatalf("code=%d", rr.Code)
	}
	challenges := rr.Header()["Proxy-Authenticate"]
	if len(challenges) != 2 {
		t.Fatalf("challenges=%v", challenges)
	}
	joined := strings.Join(challenges, " ")
	if !strings.Contains(joined, "Basic realm=") || !strings.Contains(joined, "Bearer realm=") {
		t.Fatalf("challenges=%v", challenges)
	}
}
