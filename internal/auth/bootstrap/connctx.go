package bootstrap

import (
	"context"
	"net"
)

type connContextKey struct{}

// ContextWithConn attaches the underlying net.Conn (e.g. *net.UnixConn) for peercred.
func ContextWithConn(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connContextKey{}, c)
}

func connFromContext(ctx context.Context) net.Conn {
	c, _ := ctx.Value(connContextKey{}).(net.Conn)
	return c
}
