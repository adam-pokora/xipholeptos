package credstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// AppRoleRequest identifies AppRole credentials in the credential provider and
// the destination Vault that should mint a short-lived token.
type AppRoleRequest struct {
	UpstreamID    string
	CredentialID  string
	TenantID      string
	ClientID      string
	RoleIDField   string
	SecretIDField string
	AppRoleMount  string
	DestBaseURL   string
}

// AppRoleMinter mints a destination Vault token from KV-stored AppRole credentials.
type AppRoleMinter interface {
	MintAppRole(ctx context.Context, req AppRoleRequest) (Credential, error)
}

// MintAppRole reads role_id/secret_id from KV, logs into the destination Vault,
// and returns a cached short-lived token. Secrets are never logged.
func (f *VaultKVv2Fetcher) MintAppRole(ctx context.Context, req AppRoleRequest) (Credential, error) {
	if f == nil {
		return Credential{}, fmt.Errorf("%w: credential provider not configured", ErrCredential)
	}
	req = normalizeAppRoleRequest(req)
	if err := validateAppRoleRequest(req); err != nil {
		return Credential{}, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	cacheKey := req.UpstreamID + "\x00" + req.CredentialID + "\x00" + req.DestBaseURL

	if tok, ok := f.appRoleCache.getFresh(cacheKey); ok {
		return Credential{Secret: tok.token, ExpiresAt: tok.expiresAt}, nil
	}

	v, err, _ := f.appRoleGroup.Do(cacheKey, func() (any, error) {
		if tok, ok := f.appRoleCache.getFresh(cacheKey); ok {
			return Credential{Secret: tok.token, ExpiresAt: tok.expiresAt}, nil
		}
		if tok, ok := f.appRoleCache.getStale(cacheKey); ok && tok.renewable {
			renewed, err := f.renewMinted(ctx, req.DestBaseURL, tok.token)
			if err == nil {
				f.appRoleCache.put(cacheKey, renewed)
				return Credential{Secret: renewed.token, ExpiresAt: renewed.expiresAt}, nil
			}
		}
		minted, err := f.loginAppRole(ctx, req)
		if err != nil {
			return Credential{}, err
		}
		f.appRoleCache.put(cacheKey, minted)
		return Credential{Secret: minted.token, ExpiresAt: minted.expiresAt}, nil
	})
	if err != nil {
		return Credential{}, err
	}
	return v.(Credential), nil
}

func normalizeAppRoleRequest(req AppRoleRequest) AppRoleRequest {
	req.UpstreamID = strings.TrimSpace(req.UpstreamID)
	req.CredentialID = strings.TrimSpace(req.CredentialID)
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.ClientID = strings.TrimSpace(req.ClientID)
	req.RoleIDField = strings.TrimSpace(req.RoleIDField)
	if req.RoleIDField == "" {
		req.RoleIDField = "role_id"
	}
	req.SecretIDField = strings.TrimSpace(req.SecretIDField)
	if req.SecretIDField == "" {
		req.SecretIDField = "secret_id"
	}
	req.AppRoleMount = strings.TrimSpace(req.AppRoleMount)
	if req.AppRoleMount == "" {
		req.AppRoleMount = "approle"
	}
	req.DestBaseURL = strings.TrimRight(strings.TrimSpace(req.DestBaseURL), "/")
	return req
}

func validateAppRoleRequest(req AppRoleRequest) error {
	if req.CredentialID == "" {
		return fmt.Errorf("credential_id is required")
	}
	if err := validatePathSegment(req.CredentialID); err != nil {
		return fmt.Errorf("credential_id: %w", err)
	}
	if req.TenantID != "" {
		if err := validatePathSegment(req.TenantID); err != nil {
			return fmt.Errorf("tenant_id: %w", err)
		}
	}
	if err := validatePathSegment(req.AppRoleMount); err != nil {
		return fmt.Errorf("approle_mount: %w", err)
	}
	if strings.Contains(req.AppRoleMount, "/") {
		return fmt.Errorf("approle_mount must be a single path segment")
	}
	u, err := url.Parse(req.DestBaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("destination vault URL is invalid")
	}
	return nil
}

func (f *VaultKVv2Fetcher) loginAppRole(ctx context.Context, req AppRoleRequest) (mintedToken, error) {
	path, err := expandPathTemplate(f.pathTemplate, Ref{
		CredentialID: req.CredentialID,
		TenantID:     req.TenantID,
		ClientID:     req.ClientID,
	})
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	data, _, err := f.fetchKVData(ctx, path)
	if err != nil {
		return mintedToken{}, err
	}
	roleID, err := stringField(data, req.RoleIDField)
	if err != nil {
		return mintedToken{}, err
	}
	secretID, err := stringField(data, req.SecretIDField)
	if err != nil {
		return mintedToken{}, err
	}

	payload, err := json.Marshal(map[string]string{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	loginURL := req.DestBaseURL + "/v1/auth/" + url.PathEscape(req.AppRoleMount) + "/login"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, bytes.NewReader(payload))
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := f.client.Do(httpReq)
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: read approle login: %v", ErrUnavailable, err)
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return mintedToken{}, fmt.Errorf("%w: approle login status %d", ErrUnavailable, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return mintedToken{}, fmt.Errorf("%w: approle login status %d", ErrCredential, resp.StatusCode)
	}
	return parseMintedAuth(body, f.cacheDefaultTTL)
}

func (f *VaultKVv2Fetcher) renewMinted(ctx context.Context, destBaseURL, token string) (mintedToken, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, destBaseURL+"/v1/auth/token/renew-self", nil)
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	httpReq.Header.Set(f.authHeader, token)
	resp, err := f.client.Do(httpReq)
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return mintedToken{}, fmt.Errorf("%w: read renew-self: %v", ErrUnavailable, err)
	}
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return mintedToken{}, fmt.Errorf("%w: renew-self status %d", ErrUnavailable, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return mintedToken{}, fmt.Errorf("%w: renew-self status %d", ErrCredential, resp.StatusCode)
	}
	minted, err := parseMintedAuthOptionalToken(body, f.cacheDefaultTTL, token)
	if err != nil {
		return mintedToken{}, err
	}
	return minted, nil
}

func parseMintedAuth(body []byte, defaultTTL time.Duration) (mintedToken, error) {
	return parseMintedAuthOptionalToken(body, defaultTTL, "")
}

func parseMintedAuthOptionalToken(body []byte, defaultTTL time.Duration, fallback string) (mintedToken, error) {
	var envelope struct {
		Auth *struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
			Renewable     bool   `json:"renewable"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return mintedToken{}, fmt.Errorf("%w: decode vault auth: %v", ErrCredential, err)
	}
	if envelope.Auth == nil {
		return mintedToken{}, fmt.Errorf("%w: minted token is empty", ErrCredential)
	}
	tok := strings.TrimSpace(envelope.Auth.ClientToken)
	if tok == "" {
		tok = strings.TrimSpace(fallback)
	}
	if tok == "" {
		return mintedToken{}, fmt.Errorf("%w: minted token is empty", ErrCredential)
	}
	ttl := time.Duration(envelope.Auth.LeaseDuration) * time.Second
	if ttl <= 0 {
		ttl = defaultTTL
	}
	return mintedToken{
		token:     tok,
		renewable: envelope.Auth.Renewable,
		expiresAt: time.Now().Add(ttl),
	}, nil
}

func stringField(data map[string]any, field string) (string, error) {
	raw, ok := data[field]
	if !ok {
		return "", fmt.Errorf("%w: secret field %q missing", ErrCredential, field)
	}
	s, ok := raw.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("%w: secret field %q is empty or not a string", ErrCredential, field)
	}
	return strings.TrimSpace(s), nil
}

type mintedToken struct {
	token     string
	renewable bool
	expiresAt time.Time
}

type mintedCache struct {
	mu         sync.Mutex
	data       map[string]mintedToken
	max        int
	defaultTTL time.Duration
	skew       time.Duration
}

func newMintedCache(max int, defaultTTL, skew time.Duration) *mintedCache {
	return &mintedCache{
		data:       make(map[string]mintedToken),
		max:        max,
		defaultTTL: defaultTTL,
		skew:       skew,
	}
}

func (c *mintedCache) getFresh(key string) (mintedToken, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.data[key]
	if !ok {
		return mintedToken{}, false
	}
	if !e.expiresAt.After(time.Now().Add(c.skew)) {
		return mintedToken{}, false
	}
	return e, true
}

func (c *mintedCache) getStale(key string) (mintedToken, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.data[key]
	if !ok {
		return mintedToken{}, false
	}
	if !e.expiresAt.After(time.Now()) {
		delete(c.data, key)
		return mintedToken{}, false
	}
	return e, true
}

func (c *mintedCache) put(key string, tok mintedToken) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if tok.expiresAt.IsZero() {
		tok.expiresAt = time.Now().Add(c.defaultTTL)
	}
	if len(c.data) >= c.max {
		for k := range c.data {
			delete(c.data, k)
			break
		}
	}
	c.data[key] = tok
}
