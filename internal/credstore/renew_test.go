package credstore_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"xipholeptos/internal/config"
	"xipholeptos/internal/credstore"
)

func TestRenewSelf(t *testing.T) {
	var seenToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/token/renew-self" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		seenToken = r.Header.Get("X-Vault-Token")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "vault-token-renewed",
				"lease_duration": 120,
				"renewable":      true,
			},
		})
	}))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("vault-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := credstore.NewVaultKVv2(config.CredentialProviderConfig{
		BaseURL:      srv.URL,
		PathTemplate: "/v1/secret/data/{credential_id}",
		Auth:         config.CredentialAuthConfig{TokenFile: tokenFile},
		SecretField:  "token",
		RenewSelf:    true,
		Cache:        config.CredentialCacheConfig{DefaultTTL: config.Duration(time.Hour), MaxEntries: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.RenewSelf(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if seenToken != "vault-token" {
		t.Fatalf("request token=%q", seenToken)
	}
	if !res.Renewable || res.LeaseDuration != 120*time.Second || res.ClientToken != "vault-token-renewed" {
		t.Fatalf("res=%+v", res)
	}
	if !f.RenewSelfEnabled() {
		t.Fatal("expected renew enabled")
	}
}

func TestRenewSelfLoopStopsWhenNotRenewable(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "t",
				"lease_duration": 60,
				"renewable":      false,
			},
		})
	}))
	defer srv.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte("t"), 0o600)
	f, err := credstore.NewVaultKVv2(config.CredentialProviderConfig{
		BaseURL:      srv.URL,
		PathTemplate: "/v1/secret/data/{credential_id}",
		Auth:         config.CredentialAuthConfig{TokenFile: tokenFile},
		SecretField:  "token",
		RenewSelf:    true,
		Cache:        config.CredentialCacheConfig{DefaultTTL: config.Duration(time.Hour), MaxEntries: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.StartRenewSelfLoop(ctx, nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if calls.Load() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if calls.Load() < 1 {
		t.Fatal("renew loop never called")
	}
	time.Sleep(100 * time.Millisecond)
	n := calls.Load()
	time.Sleep(200 * time.Millisecond)
	if calls.Load() != n {
		t.Fatalf("loop continued after non-renewable: %d -> %d", n, calls.Load())
	}
}
