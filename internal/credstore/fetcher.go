package credstore

import (
	"context"
	"time"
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
