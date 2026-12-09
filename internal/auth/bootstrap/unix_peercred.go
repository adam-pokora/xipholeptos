//go:build linux

package bootstrap

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"syscall"
)

// UnixPeercred maps SO_PEERCRED from a unix admin socket to client_id "uid:<uid>".
type UnixPeercred struct {
	// MapUID optionally maps numeric UID to client_id; if nil, uses "uid:<n>".
	MapUID func(uid uint32) string
}

// NewUnixPeercred constructs a unix_peercred authenticator.
func NewUnixPeercred() *UnixPeercred {
	return &UnixPeercred{}
}

// Name implements Authenticator.
func (a *UnixPeercred) Name() string { return "unix_peercred" }

// Authenticate implements Authenticator.
func (a *UnixPeercred) Authenticate(ctx context.Context, r *http.Request) (string, error) {
	_ = ctx
	conn := connFromContext(r.Context())
	if conn == nil {
		return "", ErrNotApplicable
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return "", ErrNotApplicable
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	var (
		cred  *syscall.Ucred
		opErr error
	)
	err = raw.Control(func(fd uintptr) {
		cred, opErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	if opErr != nil {
		return "", fmt.Errorf("%w: %v", ErrUnauthorized, opErr)
	}
	if cred == nil {
		return "", ErrUnauthorized
	}
	if a.MapUID != nil {
		id := a.MapUID(cred.Uid)
		if id == "" {
			return "", ErrUnauthorized
		}
		return id, nil
	}
	return fmt.Sprintf("uid:%d", cred.Uid), nil
}
