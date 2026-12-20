package bootstrap

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"xipholeptos/internal/config"
)

const (
	jwksMinRefresh = 30 * time.Second
	jwksMaxAge     = 10 * time.Minute
	jwtLeeway      = 30 * time.Second
)

// JWKSVerifier verifies Kubernetes service-account JWTs against a JWKS endpoint.
type JWKSVerifier struct {
	issuer    string
	audience  string
	jwksURL   string
	tokenFile string
	client    *http.Client
	now       func() time.Time

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	fetchedAt time.Time
}

// NewJWKSVerifier builds a verifier from a kubernetes_sa_jwt bootstrap entry.
func NewJWKSVerifier(cfg config.BootstrapAuthConfig) (*JWKSVerifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.JWKSURL == "" {
		return nil, errors.New("kubernetes_sa_jwt requires issuer, audience and jwks_url")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.JWKSCAFile != "" {
		pem, err := os.ReadFile(cfg.JWKSCAFile)
		if err != nil {
			return nil, fmt.Errorf("jwks_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("jwks_ca_file: no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	return &JWKSVerifier{
		issuer:    cfg.Issuer,
		audience:  cfg.Audience,
		jwksURL:   cfg.JWKSURL,
		tokenFile: cfg.JWKSTokenFile,
		client: &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
		now: time.Now,
	}, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// Verify implements JWTVerifier: checks signature, iss, aud, exp and nbf, then maps claims to a client_id.
func (v *JWKSVerifier) Verify(ctx context.Context, raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed jwt")
	}
	var hdr jwtHeader
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return "", fmt.Errorf("jwt header: %w", err)
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return "", fmt.Errorf("unsupported jwt alg %q", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", fmt.Errorf("jwt signature: %w", err)
	}
	key, err := v.key(ctx, hdr.Kid)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := verifySignature(hdr.Alg, key, digest[:], sig); err != nil {
		return "", err
	}

	var claims map[string]any
	if err := decodeSegment(parts[1], &claims); err != nil {
		return "", fmt.Errorf("jwt claims: %w", err)
	}
	if iss, _ := claims["iss"].(string); iss != v.issuer {
		return "", fmt.Errorf("jwt issuer %q not accepted", iss)
	}
	if !audienceContains(claims["aud"], v.audience) {
		return "", errors.New("jwt audience not accepted")
	}
	now := v.now()
	exp, ok := numericClaim(claims, "exp")
	if !ok {
		return "", errors.New("jwt missing exp")
	}
	if !now.Before(exp.Add(jwtLeeway)) {
		return "", errors.New("jwt expired")
	}
	if nbf, ok := numericClaim(claims, "nbf"); ok && now.Add(jwtLeeway).Before(nbf) {
		return "", errors.New("jwt not yet valid")
	}
	id := ClientIDFromSAClaims(claims)
	if id == "" {
		return "", errors.New("jwt has no service account identity")
	}
	return id, nil
}

func (v *JWKSVerifier) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	stale := v.keys == nil || v.now().Sub(v.fetchedAt) > jwksMaxAge
	if k, ok := v.lookup(kid); ok && !stale {
		return k, nil
	}
	if stale || v.now().Sub(v.fetchedAt) >= jwksMinRefresh {
		if err := v.refresh(ctx); err != nil && v.keys == nil {
			return nil, err
		}
	}
	if k, ok := v.lookup(kid); ok {
		return k, nil
	}
	return nil, fmt.Errorf("no jwks key for kid %q", kid)
}

func (v *JWKSVerifier) lookup(kid string) (crypto.PublicKey, bool) {
	if kid == "" && len(v.keys) == 1 {
		for _, k := range v.keys {
			return k, true
		}
	}
	k, ok := v.keys[kid]
	return k, ok
}

func (v *JWKSVerifier) refresh(ctx context.Context) error {
	v.fetchedAt = v.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	if v.tokenFile != "" {
		tok, err := os.ReadFile(v.tokenFile)
		if err != nil {
			return fmt.Errorf("jwks_token_file: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch jwks: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read jwks: %w", err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return err
	}
	v.keys = keys
	return nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWKS(body []byte) (map[string]crypto.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	keys := make(map[string]crypto.PublicKey)
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, err1 := decodeBigInt(k.N)
			e, err2 := decodeBigInt(k.E)
			if err1 != nil || err2 != nil || !e.IsInt64() || e.Int64() < 3 || n.BitLen() < 2048 {
				continue
			}
			keys[k.Kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			x, err1 := base64.RawURLEncoding.DecodeString(k.X)
			y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
				continue
			}
			point := append(append([]byte{4}, x...), y...)
			if _, err := ecdh.P256().NewPublicKey(point); err != nil {
				continue
			}
			keys[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks contains no usable signing keys")
	}
	return keys, nil
}

func verifySignature(alg string, key crypto.PublicKey, digest, sig []byte) error {
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt alg/key type mismatch")
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig); err != nil {
			return errors.New("jwt signature invalid")
		}
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return errors.New("jwt alg/key type mismatch")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("jwt signature invalid")
		}
	default:
		return fmt.Errorf("unsupported jwt alg %q", alg)
	}
	return nil
}

func decodeSegment(seg string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func decodeBigInt(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("bad integer")
	}
	return new(big.Int).SetBytes(b), nil
}

func audienceContains(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, v := range a {
			if s, ok := v.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func numericClaim(claims map[string]any, name string) (time.Time, bool) {
	f, ok := claims[name].(float64)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}
