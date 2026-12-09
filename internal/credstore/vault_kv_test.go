package credstore_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"xipholeptos/internal/config"
	"xipholeptos/internal/credstore"
)

func TestVaultFetchAndCache(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("X-Vault-Token") != "vault-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"token": "saas-secret",
				},
				"metadata": map[string]any{"version": 3},
			},
		})
	}))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("vault-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := credstore.NewVaultKVv2(config.CredentialProviderConfig{
		BaseURL:      srv.URL,
		PathTemplate: "/v1/secret/data/{credential_id}",
		Auth:         config.CredentialAuthConfig{Header: "X-Vault-Token", TokenFile: tokenFile},
		SecretField:  "token",
		Timeout:      config.Milliseconds(5 * time.Second),
		Cache: config.CredentialCacheConfig{
			DefaultTTL:  config.Duration(time.Hour),
			RefreshSkew: config.Duration(time.Minute),
			MaxEntries:  10,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := f.Fetch(context.Background(), credstore.Ref{CredentialID: "saas/vendor"})
	if err != nil {
		t.Fatal(err)
	}
	if cred.Secret != "saas-secret" || cred.Version != 3 {
		t.Fatalf("cred=%+v", cred)
	}
	_, err = f.Fetch(context.Background(), credstore.Ref{CredentialID: "saas/vendor"})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("calls=%d want 1 (cache)", calls)
	}
}

func TestVaultRejectsNilData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": nil}})
	}))
	defer srv.Close()
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte("t"), 0o600)
	f, err := credstore.NewVaultKVv2(config.CredentialProviderConfig{
		BaseURL:      srv.URL,
		PathTemplate: "/v1/secret/data/{credential_id}",
		Auth:         config.CredentialAuthConfig{TokenFile: tokenFile},
		SecretField:  "token",
		Cache:        config.CredentialCacheConfig{DefaultTTL: config.Duration(time.Hour), MaxEntries: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Fetch(context.Background(), credstore.Ref{CredentialID: "x"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestRejectBadCredentialID(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte("t"), 0o600)
	f, err := credstore.NewVaultKVv2(config.CredentialProviderConfig{
		BaseURL:      "http://127.0.0.1:1",
		PathTemplate: "/v1/secret/data/{credential_id}",
		Auth:         config.CredentialAuthConfig{TokenFile: tokenFile},
		SecretField:  "token",
		Cache:        config.CredentialCacheConfig{DefaultTTL: config.Duration(time.Hour), MaxEntries: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Fetch(context.Background(), credstore.Ref{CredentialID: "../etc"})
	if err == nil {
		t.Fatal("expected reject")
	}
}
