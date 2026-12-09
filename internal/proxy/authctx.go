package proxy

import (
	"context"
	"time"
)

type clientAuthKey struct{}

// ClientAuth holds per-connection proxy client authentication state.
type ClientAuth struct {
	ClientID  string
	TokenHash string
	ExpiresAt time.Time
}

// WithClientAuth attaches ClientAuth to a context.
func WithClientAuth(ctx context.Context, auth ClientAuth) context.Context {
	return context.WithValue(ctx, clientAuthKey{}, auth)
}

// ClientAuthFromContext returns ClientAuth if present.
func ClientAuthFromContext(ctx context.Context) (ClientAuth, bool) {
	v, ok := ctx.Value(clientAuthKey{}).(ClientAuth)
	return v, ok
}
