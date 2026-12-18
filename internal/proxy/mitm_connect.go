package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"xipholeptos/internal/config"
	"xipholeptos/internal/credstore"
	"xipholeptos/internal/inject"
	"xipholeptos/internal/mitm"
)

func (h *coreHandler) handleConnectMITM(w http.ResponseWriter, r *http.Request, authority string) {
	if h.mitm == nil {
		http.Error(w, "mitm not configured", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		h.logger.Error("response writer does not support hijacking")
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		h.logger.Error("CONNECT hijack failed", "authority", authority, "error", err)
		return
	}

	if err := sendConnectEstablished(buf); err != nil {
		h.logger.Warn("failed to send CONNECT response", "authority", authority, "error", err)
		clientConn.Close()
		return
	}

	rawClient := io.Reader(clientConn)
	if buf.Reader.Buffered() > 0 {
		rawClient = io.MultiReader(buf.Reader, clientConn)
	}

	connectHost := mitm.HostFromAuthority(authority)
	leaf, err := h.mitm.Certificate(connectHost)
	if err != nil {
		h.logger.Warn("MITM leaf mint failed", "host", connectHost, "error", err)
		clientConn.Close()
		return
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// Reject SNI≠CONNECT during handshake so both sides fail fast.
			if err := mitm.AssertHostSNIEqual(authority, chi.ServerName); err != nil {
				return nil, err
			}
			if chi.ServerName == "" {
				return leaf, nil
			}
			return h.mitm.Certificate(chi.ServerName)
		},
	}
	tlsServer := tls.Server(&bufConn{Conn: clientConn, r: rawClient}, tlsCfg)
	if err := tlsServer.HandshakeContext(r.Context()); err != nil {
		h.logger.Warn("MITM handshake failed", "authority", authority, "error", err)
		closeTLS(tlsServer)
		return
	}
	// Belt-and-suspenders: re-check negotiated ServerName after handshake.
	if err := mitm.AssertHostSNIEqual(authority, tlsServer.ConnectionState().ServerName); err != nil {
		h.logger.Warn("CONNECT/SNI mismatch", "error", err)
		closeTLS(tlsServer)
		return
	}

	br := bufio.NewReader(tlsServer)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				h.logger.Warn("MITM read request failed", "error", err)
			}
			closeTLS(tlsServer)
			return
		}

		// Re-check after each request so mid-tunnel revoke/expiry closes before inject/upstream.
		if h.tokens != nil {
			if auth, ok := ClientAuthFromContext(r.Context()); ok {
				if _, err := h.tokens.ValidateHash(auth.TokenHash); err != nil {
					// Close TLS so client reconnects and receives a real outer 407.
					closeTLS(tlsServer)
					return
				}
			}
		}

		if isUpgradeRequest(req) {
			writeMITMError(tlsServer, http.StatusNotImplemented, "upgrade not supported")
			closeTLS(tlsServer)
			return
		}

		if err := mitm.AssertInnerHostEqual(authority, req.Host); err != nil {
			h.logger.Warn("inner Host mismatch", "error", err)
			writeMITMError(tlsServer, http.StatusBadRequest, "bad request")
			closeTLS(tlsServer)
			return
		}

		target := &url.URL{
			Scheme:   "https",
			Host:     authorityHostPort(authority),
			Path:     req.URL.Path,
			RawQuery: req.URL.RawQuery,
		}
		if target.Host == "" {
			target.Host = req.Host
		}
		if !h.matcher.AllowURL(target) {
			writeMITMError(tlsServer, http.StatusForbidden, "blocked by policy")
			tlsServer.Close()
			return
		}

		outReq := req.Clone(r.Context())
		outReq.URL = target
		outReq.RequestURI = ""
		outReq.Header.Del("Proxy-Authorization")
		outReq.Header.Del("Proxy-Connection")

		if err := h.applyInject(r.Context(), outReq); err != nil {
			status, msg := injectErrorStatus(err)
			h.logger.Warn("inject failed", "status", status, "error", err)
			writeMITMError(tlsServer, status, msg)
			closeTLS(tlsServer)
			return
		}

		resp, err := h.mitmTransport.RoundTrip(outReq)
		if err != nil {
			h.logger.Warn("MITM upstream failed", "error", err)
			writeMITMError(tlsServer, http.StatusBadGateway, "upstream request failed")
			closeTLS(tlsServer)
			return
		}

		if err := resp.Write(tlsServer); err != nil {
			resp.Body.Close()
			closeTLS(tlsServer)
			return
		}
		resp.Body.Close()

		if req.Close || resp.Close || !isKeepAlive(req, resp) {
			closeTLS(tlsServer)
			return
		}
	}
}

func closeTLS(c *tls.Conn) {
	if c == nil {
		return
	}
	// Close the underlying net.Conn directly to avoid close_notify waits on pipes/tests.
	_ = c.NetConn().Close()
}

func (h *coreHandler) applyInject(ctx context.Context, req *http.Request) error {
	if h.inject == nil {
		return nil
	}
	clientID := ""
	if auth, ok := ClientAuthFromContext(ctx); ok {
		clientID = auth.ClientID
	}
	res, err := h.inject.Match(clientID, req.Method, req.URL)
	if err != nil {
		return err
	}
	if !res.Matched {
		return nil
	}
	if h.creds == nil {
		return errors.New("credential provider not configured")
	}
	var cred credstore.Credential
	if res.Mode == config.CredentialModeAppRole {
		minter, ok := h.creds.(credstore.AppRoleMinter)
		if !ok {
			return fmt.Errorf("%w: approle minting is not supported by the credential provider", credstore.ErrCredential)
		}
		if req.URL == nil || req.URL.Scheme == "" || req.URL.Host == "" {
			return fmt.Errorf("%w: approle destination URL is missing", credstore.ErrCredential)
		}
		cred, err = minter.MintAppRole(ctx, credstore.AppRoleRequest{
			UpstreamID:    res.UpstreamID,
			CredentialID:  res.CredentialID,
			TenantID:      res.TenantID,
			ClientID:      clientID,
			RoleIDField:   res.RoleIDField,
			SecretIDField: res.SecretIDField,
			AppRoleMount:  res.AppRoleMount,
			DestBaseURL:   req.URL.Scheme + "://" + req.URL.Host,
		})
	} else {
		cred, err = h.creds.Fetch(ctx, credstore.Ref{
			CredentialID: res.CredentialID,
			TenantID:     res.TenantID,
			ClientID:     clientID,
			SecretField:  res.SecretField,
		})
	}
	if err != nil {
		return err
	}
	return inject.Apply(req, res.Inject, cred.Secret)
}

// injectErrorStatus maps an applyInject error to a client status and a generic body
// (provider error text is never echoed to clients).
func injectErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, inject.ErrPolicyDenied):
		return http.StatusForbidden, "blocked by policy"
	case errors.Is(err, credstore.ErrUnavailable):
		return http.StatusServiceUnavailable, "credential provider unavailable"
	default:
		return http.StatusBadGateway, "credential unavailable"
	}
}

func authorityHostPort(authority string) string {
	if authority == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(authority); err == nil {
		return authority
	}
	return net.JoinHostPort(authority, "443")
}

func isKeepAlive(req *http.Request, resp *http.Response) bool {
	if req.ProtoMajor >= 1 && req.ProtoMinor >= 1 {
		return !strings.EqualFold(req.Header.Get("Connection"), "close") &&
			!strings.EqualFold(resp.Header.Get("Connection"), "close")
	}
	return false
}

func writeMITMError(w io.Writer, status int, msg string) {
	resp := &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          io.NopCloser(strings.NewReader(msg)),
		ContentLength: int64(len(msg)),
	}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp.Header.Set("Connection", "close")
	_ = resp.Write(w)
}

// bufConn wraps a net.Conn with a custom reader (for leftover CONNECT buffered bytes).
type bufConn struct {
	net.Conn
	r io.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }
