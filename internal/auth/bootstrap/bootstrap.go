package bootstrap

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"xipholeptos/internal/config"
)

// Authenticator maps an admin-listener request to a client_id.
type Authenticator interface {
	// Name returns the configured type.
	Name() string
	// Authenticate returns the client_id or an error if this backend does not apply / fails.
	Authenticate(ctx context.Context, r *http.Request) (clientID string, err error)
}

var (
	// ErrNotApplicable means this authenticator does not match the request (try next).
	ErrNotApplicable = errors.New("bootstrap authenticator not applicable")
	// ErrUnauthorized means credentials were present but invalid.
	ErrUnauthorized = errors.New("bootstrap unauthorized")
)

// Chain tries authenticators in order; first non-ErrNotApplicable wins.
type Chain struct {
	authenticators []Authenticator
}

// NewTestChain builds a Chain from explicit authenticators (tests).
func NewTestChain(auths ...Authenticator) *Chain {
	return &Chain{authenticators: auths}
}

// NewChain builds a Chain from config entries. Unsupported types error at construction.
func NewChain(cfgs []config.BootstrapAuthConfig) (*Chain, error) {
	var auths []Authenticator
	for i, c := range cfgs {
		a, err := New(c)
		if err != nil {
			return nil, fmt.Errorf("bootstrap[%d]: %w", i, err)
		}
		auths = append(auths, a)
	}
	if len(auths) == 0 {
		return nil, errors.New("at least one bootstrap authenticator required")
	}
	return &Chain{authenticators: auths}, nil
}

// Authenticate runs the chain.
func (c *Chain) Authenticate(ctx context.Context, r *http.Request) (string, error) {
	var last error
	for _, a := range c.authenticators {
		id, err := a.Authenticate(ctx, r)
		if err == nil {
			return id, nil
		}
		if errors.Is(err, ErrNotApplicable) {
			continue
		}
		last = err
		if errors.Is(err, ErrUnauthorized) {
			return "", err
		}
	}
	if last != nil {
		return "", last
	}
	return "", ErrUnauthorized
}

// New constructs a single Authenticator from config.
func New(cfg config.BootstrapAuthConfig) (Authenticator, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case "mtls":
		return NewMTLS(cfg.IdentityField), nil
	case "kubernetes_sa_jwt":
		verifier, err := NewJWKSVerifier(cfg)
		if err != nil {
			return nil, err
		}
		a := NewKubernetesSAJWT(cfg)
		a.Verifier = verifier.Verify
		return a, nil
	case "unix_peercred":
		return NewUnixPeercred(), nil
	default:
		return nil, fmt.Errorf("unsupported bootstrap type %q", cfg.Type)
	}
}

// MTLSAuthenticator maps client certificate identity to client_id.
type MTLSAuthenticator struct {
	field string // cn | spiffe
}

// NewMTLS creates an mTLS authenticator. identityField defaults to "cn".
func NewMTLS(identityField string) *MTLSAuthenticator {
	field := strings.ToLower(strings.TrimSpace(identityField))
	if field == "" {
		field = "cn"
	}
	return &MTLSAuthenticator{field: field}
}

// Name implements Authenticator.
func (a *MTLSAuthenticator) Name() string { return "mtls" }

// Authenticate implements Authenticator.
func (a *MTLSAuthenticator) Authenticate(ctx context.Context, r *http.Request) (string, error) {
	_ = ctx
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", ErrNotApplicable
	}
	cert := r.TLS.PeerCertificates[0]
	switch a.field {
	case "spiffe":
		id := spiffeID(cert)
		if id == "" {
			return "", ErrUnauthorized
		}
		return id, nil
	case "cn":
		cn := strings.TrimSpace(cert.Subject.CommonName)
		if cn == "" {
			return "", ErrUnauthorized
		}
		return cn, nil
	default:
		return "", fmt.Errorf("unsupported mtls identity_field %q", a.field)
	}
}

func spiffeID(cert *x509.Certificate) string {
	for _, uri := range cert.URIs {
		if uri != nil && uri.Scheme == "spiffe" {
			return uri.String()
		}
	}
	return ""
}
