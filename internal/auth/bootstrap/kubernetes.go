package bootstrap

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"xipholeptos/internal/config"
)

// JWTVerifier validates a raw JWT and returns the client_id claim mapping.
type JWTVerifier func(ctx context.Context, rawJWT string) (clientID string, err error)

// KubernetesSAJWT authenticates admin callers with a projected service-account JWT.
// Cryptographic verification is provided via Verifier (JWKS / test double).
type KubernetesSAJWT struct {
	audience string
	issuer   string
	jwksURL  string
	Verifier JWTVerifier
}

// NewKubernetesSAJWT builds a kubernetes_sa_jwt authenticator from config.
func NewKubernetesSAJWT(cfg config.BootstrapAuthConfig) *KubernetesSAJWT {
	return &KubernetesSAJWT{
		audience: strings.TrimSpace(cfg.Audience),
		issuer:   strings.TrimSpace(cfg.Issuer),
		jwksURL:  strings.TrimSpace(cfg.JWKSURL),
	}
}

// Name implements Authenticator.
func (a *KubernetesSAJWT) Name() string { return "kubernetes_sa_jwt" }

// Authenticate implements Authenticator.
func (a *KubernetesSAJWT) Authenticate(ctx context.Context, r *http.Request) (string, error) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return "", ErrNotApplicable
	}
	parts := strings.SplitN(raw, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", ErrNotApplicable
	}
	jwt := strings.TrimSpace(parts[1])
	if jwt == "" {
		return "", ErrUnauthorized
	}

	if a.Verifier != nil {
		id, err := a.Verifier(ctx, jwt)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
		if strings.TrimSpace(id) == "" {
			return "", ErrUnauthorized
		}
		return id, nil
	}

	// Without a Verifier, reject rather than accept unverified JWTs.
	// Production wiring attaches a JWKS-backed Verifier at process start.
	_ = a.jwksURL
	_ = a.audience
	_ = a.issuer
	return "", fmt.Errorf("%w: kubernetes_sa_jwt verifier not configured", ErrUnauthorized)
}

// DecodeUnverifiedClaims parses JWT payload claims without verifying the signature.
// Intended for tests and claim inspection after Verifier succeeds — never for auth alone.
func DecodeUnverifiedClaims(rawJWT string) (map[string]any, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("malformed jwt")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// ClientIDFromSAClaims maps common Kubernetes SA JWT claims to a client_id.
func ClientIDFromSAClaims(claims map[string]any) string {
	if v, ok := claims["sub"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	if nested, ok := claims["kubernetes.io"].(map[string]any); ok {
		if sa, ok := nested["serviceaccount"].(map[string]any); ok {
			ns, _ := sa["namespace"].(string)
			name, _ := sa["name"].(string)
			if name != "" {
				if ns != "" {
					return ns + ":" + name
				}
				return name
			}
		}
	}
	return ""
}
