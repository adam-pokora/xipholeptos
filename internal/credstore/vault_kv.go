package credstore

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"xipholeptos/internal/config"
)

// VaultKVv2Fetcher reads secrets from pca-vault / Vault KV v2.
type VaultKVv2Fetcher struct {
	baseURL        string
	pathTemplate   string
	authHeader     string
	tokens         *TokenFile
	secretField    string
	expiresAtField string
	client         *http.Client
	cache          *credCache
	group          singleflight.Group
}

// NewVaultKVv2 builds a fetcher from credential_provider config.
func NewVaultKVv2(cfg config.CredentialProviderConfig) (*VaultKVv2Fetcher, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		return nil, errors.New("credential_provider.base_url required")
	}
	if strings.TrimSpace(cfg.PathTemplate) == "" {
		return nil, errors.New("credential_provider.path_template required")
	}
	if strings.TrimSpace(cfg.Auth.TokenFile) == "" {
		return nil, errors.New("credential_provider.auth.token_file required")
	}
	tf, err := NewTokenFile(cfg.Auth.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("vault token file: %w", err)
	}
	header := strings.TrimSpace(cfg.Auth.Header)
	if header == "" {
		header = "X-Vault-Token"
	}
	secretField := strings.TrimSpace(cfg.SecretField)
	if secretField == "" {
		secretField = "token"
	}
	timeout := cfg.Timeout.Duration()
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLS.CACertFile != "" {
		pem, err := os.ReadFile(cfg.TLS.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("credential_provider tls ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("credential_provider tls ca: no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.TLS.ClientCertFile != "" && cfg.TLS.ClientKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLS.ClientCertFile, cfg.TLS.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("credential_provider client cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	maxEntries := cfg.Cache.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 256
	}
	defaultTTL := cfg.Cache.DefaultTTL.Duration()
	if defaultTTL <= 0 {
		defaultTTL = 15 * time.Minute
	}
	skew := cfg.Cache.RefreshSkew.Duration()
	if skew <= 0 {
		skew = time.Minute
	}

	return &VaultKVv2Fetcher{
		baseURL:        strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		pathTemplate:   strings.TrimSpace(cfg.PathTemplate),
		authHeader:     header,
		tokens:         tf,
		secretField:    secretField,
		expiresAtField: strings.TrimSpace(cfg.ExpiresAtField),
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		},
		cache: newCredCache(maxEntries, defaultTTL, skew),
	}, nil
}

// ReloadToken re-reads the Vault token file (SIGHUP).
func (f *VaultKVv2Fetcher) ReloadToken() error {
	return f.tokens.Reload()
}

// Fetch implements Fetcher.
func (f *VaultKVv2Fetcher) Fetch(ctx context.Context, ref Ref) (Credential, error) {
	path, err := expandPathTemplate(f.pathTemplate, ref)
	if err != nil {
		return Credential{}, err
	}
	field := f.secretField
	if strings.TrimSpace(ref.SecretField) != "" {
		field = strings.TrimSpace(ref.SecretField)
	}
	cacheKey := path + "\x00" + field
	if cred, ok := f.cache.get(cacheKey); ok {
		return cred, nil
	}
	v, err, _ := f.group.Do(cacheKey, func() (any, error) {
		if cred, ok := f.cache.get(cacheKey); ok {
			return cred, nil
		}
		cred, err := f.fetchOnce(ctx, path, field)
		if err != nil {
			return Credential{}, err
		}
		f.cache.put(cacheKey, cred)
		return cred, nil
	})
	if err != nil {
		return Credential{}, err
	}
	return v.(Credential), nil
}

func (f *VaultKVv2Fetcher) fetchOnce(ctx context.Context, path, secretField string) (Credential, error) {
	token, err := f.tokens.Token()
	if err != nil {
		return Credential{}, fmt.Errorf("vault token: %w", err)
	}
	u := f.baseURL + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Credential{}, err
	}
	req.Header.Set(f.authHeader, token)
	resp, err := f.client.Do(req)
	if err != nil {
		return Credential{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Credential{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Credential{}, fmt.Errorf("vault status %d", resp.StatusCode)
	}
	var envelope struct {
		Data *struct {
			Data     map[string]any `json:"data"`
			Metadata *struct {
				Version int `json:"version"`
			} `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return Credential{}, fmt.Errorf("decode vault response: %w", err)
	}
	if envelope.Data == nil || envelope.Data.Data == nil {
		return Credential{}, errors.New("vault data.data is nil (missing or destroyed)")
	}
	raw, ok := envelope.Data.Data[secretField]
	if !ok {
		return Credential{}, fmt.Errorf("secret field %q missing", secretField)
	}
	secret, ok := raw.(string)
	if !ok || strings.TrimSpace(secret) == "" {
		return Credential{}, errors.New("secret field is empty or not a string")
	}
	cred := Credential{Secret: secret}
	if envelope.Data.Metadata != nil {
		cred.Version = envelope.Data.Metadata.Version
	}
	if f.expiresAtField != "" {
		if v, ok := envelope.Data.Data[f.expiresAtField]; ok {
			if s, ok := v.(string); ok && s != "" {
				if ts, err := time.Parse(time.RFC3339, s); err == nil {
					cred.ExpiresAt = ts
				}
			}
		}
	}
	return cred, nil
}

func expandPathTemplate(tmpl string, ref Ref) (string, error) {
	if err := validatePathSegment(ref.CredentialID); err != nil {
		return "", fmt.Errorf("credential_id: %w", err)
	}
	if ref.TenantID != "" {
		if err := validatePathSegment(ref.TenantID); err != nil {
			return "", fmt.Errorf("tenant_id: %w", err)
		}
	}
	replacer := strings.NewReplacer(
		"{credential_id}", pathEscapeSegments(ref.CredentialID),
		"{tenant_id}", pathEscapeSegments(ref.TenantID),
		"{client_id}", pathEscapeSegments(ref.ClientID),
	)
	out := replacer.Replace(tmpl)
	if !strings.HasPrefix(out, "/") {
		out = "/" + out
	}
	return out, nil
}

func validatePathSegment(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("empty")
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, "?#") {
		return errors.New("must not contain '..', '?', or '#'")
	}
	return nil
}

func pathEscapeSegments(s string) string {
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

type credCache struct {
	mu         sync.Mutex
	data       map[string]cacheEntry
	max        int
	defaultTTL time.Duration
	skew       time.Duration
}

type cacheEntry struct {
	cred      Credential
	expiresAt time.Time
}

func newCredCache(max int, defaultTTL, skew time.Duration) *credCache {
	return &credCache{
		data:       make(map[string]cacheEntry),
		max:        max,
		defaultTTL: defaultTTL,
		skew:       skew,
	}
}

func (c *credCache) get(key string) (Credential, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.data[key]
	if !ok {
		return Credential{}, false
	}
	if !e.expiresAt.After(time.Now().Add(c.skew)) {
		delete(c.data, key)
		return Credential{}, false
	}
	return e.cred, true
}

func (c *credCache) put(key string, cred Credential) {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp := cred.ExpiresAt
	if exp.IsZero() {
		exp = time.Now().Add(c.defaultTTL)
	}
	if len(c.data) >= c.max {
		for k := range c.data {
			delete(c.data, k)
			break
		}
	}
	c.data[key] = cacheEntry{cred: cred, expiresAt: exp}
}
