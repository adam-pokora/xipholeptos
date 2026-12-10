//go:build !linux

package bootstrap

import (
	"context"
	"net/http"
)

// UnixPeercred is unavailable on non-Linux platforms.
type UnixPeercred struct {
	MapUID func(uid uint32) string
}

// NewUnixPeercred constructs a stub authenticator.
func NewUnixPeercred() *UnixPeercred {
	return &UnixPeercred{}
}

// Name implements Authenticator.
func (a *UnixPeercred) Name() string { return "unix_peercred" }

// Authenticate always returns ErrNotApplicable on non-Linux.
func (a *UnixPeercred) Authenticate(ctx context.Context, r *http.Request) (string, error) {
	_ = ctx
	_ = r
	return "", ErrNotApplicable
}
