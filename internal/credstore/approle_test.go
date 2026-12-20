package credstore_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xipholeptos/internal/config"
	"xipholeptos/internal/credstore"
)

func TestMintAppRoleAndCache(t *testing.T) {
	var kvCalls, loginCalls atomic.Int32
	kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kvCalls.Add(1)
		if r.Header.Get("X-Vault-Token") != "provider-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{
					"role_id":   "role-abc",
					"secret_id": "secret-xyz",
				},
			},
		})
	}))
	defer kv.Close()

	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/approle/login" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		loginCalls.Add(1)
		if r.Header.Get("X-Vault-Token") != "" {
			t.Errorf("login sent provider token")
		}
		body, _ := io.ReadAll(r.Body)
		var payload map[string]string
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Errorf("login body: %v", err)
		}
		if payload["role_id"] != "role-abc" || payload["secret_id"] != "secret-xyz" {
			t.Errorf("login payload keys missing")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "minted-token",
				"lease_duration": 3600,
				"renewable":      true,
			},
		})
	}))
	defer dest.Close()

	f := newAppRoleFetcher(t, kv.URL, time.Hour, time.Minute)
	req := credstore.AppRoleRequest{
		UpstreamID:   "vault",
		CredentialID: "saas/vault",
		DestBaseURL:  dest.URL,
	}
	cred, err := f.MintAppRole(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Secret != "minted-token" {
		t.Fatalf("secret=%q", cred.Secret)
	}
	cred, err = f.MintAppRole(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Secret != "minted-token" {
		t.Fatalf("cached secret=%q", cred.Secret)
	}
	if kvCalls.Load() != 1 || loginCalls.Load() != 1 {
		t.Fatalf("kv=%d login=%d want 1/1", kvCalls.Load(), loginCalls.Load())
	}
}

func TestMintAppRoleRenewNearExpiry(t *testing.T) {
	var loginCalls, renewCalls atomic.Int32
	kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{"role_id": "r", "secret_id": "s"},
			},
		})
	}))
	defer kv.Close()

	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			loginCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{
					"client_token":   "minted-1",
					"lease_duration": 2,
					"renewable":      true,
				},
			})
		case "/v1/auth/token/renew-self":
			renewCalls.Add(1)
			if r.Header.Get("X-Vault-Token") != "minted-1" {
				t.Errorf("renew token=%q", r.Header.Get("X-Vault-Token"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{
					"client_token":   "minted-2",
					"lease_duration": 3600,
					"renewable":      true,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dest.Close()

	// Skew larger than lease forces the next mint to renew.
	f := newAppRoleFetcher(t, kv.URL, time.Hour, 3*time.Second)
	req := credstore.AppRoleRequest{UpstreamID: "vault", CredentialID: "saas/vault", DestBaseURL: dest.URL}
	cred, err := f.MintAppRole(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Secret != "minted-1" {
		t.Fatalf("secret=%q", cred.Secret)
	}
	cred, err = f.MintAppRole(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Secret != "minted-2" {
		t.Fatalf("renewed secret=%q", cred.Secret)
	}
	if loginCalls.Load() != 1 || renewCalls.Load() != 1 {
		t.Fatalf("login=%d renew=%d", loginCalls.Load(), renewCalls.Load())
	}
}

func TestMintAppRoleReloginWhenNotRenewable(t *testing.T) {
	var loginCalls atomic.Int32
	kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{"role_id": "r", "secret_id": "s"},
			},
		})
	}))
	defer kv.Close()
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/approle/login" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		n := loginCalls.Add(1)
		token := "minted-a"
		if n > 1 {
			token = "minted-b"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   token,
				"lease_duration": 2,
				"renewable":      false,
			},
		})
	}))
	defer dest.Close()

	f := newAppRoleFetcher(t, kv.URL, time.Hour, 3*time.Second)
	req := credstore.AppRoleRequest{UpstreamID: "vault", CredentialID: "saas/vault", DestBaseURL: dest.URL}
	if _, err := f.MintAppRole(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	cred, err := f.MintAppRole(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Secret != "minted-b" || loginCalls.Load() != 2 {
		t.Fatalf("secret=%q logins=%d", cred.Secret, loginCalls.Load())
	}
}

func TestMintAppRoleSingleflight(t *testing.T) {
	var loginCalls atomic.Int32
	kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data": map[string]any{"role_id": "r", "secret_id": "s"},
			},
		})
	}))
	defer kv.Close()
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginCalls.Add(1)
		time.Sleep(50 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{
				"client_token":   "minted-token",
				"lease_duration": 3600,
				"renewable":      true,
			},
		})
	}))
	defer dest.Close()

	f := newAppRoleFetcher(t, kv.URL, time.Hour, time.Minute)
	req := credstore.AppRoleRequest{UpstreamID: "vault", CredentialID: "saas/vault", DestBaseURL: dest.URL}
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cred, err := f.MintAppRole(context.Background(), req)
			if err != nil {
				errCh <- err
				return
			}
			if cred.Secret != "minted-token" {
				errCh <- errors.New("unexpected token")
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if loginCalls.Load() != 1 {
		t.Fatalf("loginCalls=%d want 1", loginCalls.Load())
	}
}

func TestMintAppRoleErrors(t *testing.T) {
	t.Run("missing fields", func(t *testing.T) {
		kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]any{"token": "unused"}},
			})
		}))
		defer kv.Close()
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("login should not run")
		}))
		defer dest.Close()
		f := newAppRoleFetcher(t, kv.URL, time.Hour, time.Minute)
		_, err := f.MintAppRole(context.Background(), credstore.AppRoleRequest{
			CredentialID: "saas/vault",
			DestBaseURL:  dest.URL,
		})
		if !errors.Is(err, credstore.ErrCredential) {
			t.Fatalf("err=%v", err)
		}
		if strings.Contains(err.Error(), "unused") {
			t.Fatalf("error leaked secret: %v", err)
		}
	})

	t.Run("login denied", func(t *testing.T) {
		kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]any{"role_id": "r", "secret_id": "super-secret-id"}},
			})
		}))
		defer kv.Close()
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		defer dest.Close()
		f := newAppRoleFetcher(t, kv.URL, time.Hour, time.Minute)
		_, err := f.MintAppRole(context.Background(), credstore.AppRoleRequest{
			CredentialID: "saas/vault",
			DestBaseURL:  dest.URL,
		})
		if !errors.Is(err, credstore.ErrCredential) {
			t.Fatalf("err=%v", err)
		}
		if strings.Contains(err.Error(), "super-secret-id") {
			t.Fatalf("error leaked secret_id: %v", err)
		}
	})

	t.Run("login unreachable", func(t *testing.T) {
		kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]any{"role_id": "r", "secret_id": "s"}},
			})
		}))
		defer kv.Close()
		f := newAppRoleFetcher(t, kv.URL, time.Hour, time.Minute)
		_, err := f.MintAppRole(context.Background(), credstore.AppRoleRequest{
			CredentialID: "saas/vault",
			DestBaseURL:  "http://127.0.0.1:1",
		})
		if !errors.Is(err, credstore.ErrUnavailable) {
			t.Fatalf("err=%v", err)
		}
	})

	t.Run("login 503", func(t *testing.T) {
		kv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]any{"role_id": "r", "secret_id": "s"}},
			})
		}))
		defer kv.Close()
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer dest.Close()
		f := newAppRoleFetcher(t, kv.URL, time.Hour, time.Minute)
		_, err := f.MintAppRole(context.Background(), credstore.AppRoleRequest{
			CredentialID: "saas/vault",
			DestBaseURL:  dest.URL,
		})
		if !errors.Is(err, credstore.ErrUnavailable) {
			t.Fatalf("err=%v", err)
		}
	})
}

func newAppRoleFetcher(t *testing.T, kvURL string, defaultTTL, skew time.Duration) *credstore.VaultKVv2Fetcher {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("provider-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := credstore.NewVaultKVv2(config.CredentialProviderConfig{
		BaseURL:      kvURL,
		PathTemplate: "/v1/secret/data/{credential_id}",
		Auth:         config.CredentialAuthConfig{Header: "X-Vault-Token", TokenFile: tokenFile},
		SecretField:  "token",
		Timeout:      config.Milliseconds(5 * time.Second),
		Cache: config.CredentialCacheConfig{
			DefaultTTL:  config.Duration(defaultTTL),
			RefreshSkew: config.Duration(skew),
			MaxEntries:  8,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}
