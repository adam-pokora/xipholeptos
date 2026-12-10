package credstore

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrUnavailable marks transient provider failures (network, Vault 5xx/429, unreadable token).
	ErrUnavailable = errors.New("credential provider unavailable")
	// ErrCredential marks a definitive lookup failure (denied, missing, empty or malformed secret).
	ErrCredential = errors.New("credential lookup failed")
)

// Ref identifies a secret to fetch from the credential provider.
type Ref struct {
	CredentialID string
	TenantID     string
	ClientID     string
	SecretField  string // optional per-upstream override
}

// Credential is a fetched secret (never log Secret).
type Credential struct {
	Secret    string
	ExpiresAt time.Time
	Version   int
}

// Fetcher retrieves credentials from a backend.
type Fetcher interface {
	Fetch(ctx context.Context, ref Ref) (Credential, error)
}
