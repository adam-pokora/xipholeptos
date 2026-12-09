package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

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
	tlsServer := tls.Server(&bufConn{Conn: clientConn, r: rawClient}, h.mitm.ServerTLSConfig())
	if err := tlsServer.HandshakeContext(r.Context()); err != nil {
		h.logger.Warn("MITM handshake failed", "authority", authority, "error", err)
		tlsServer.Close()
		return
	}
	state := tlsServer.ConnectionState()
	if err := mitm.AssertHostSNIEqual(authority, state.ServerName); err != nil {
		h.logger.Warn("CONNECT/SNI mismatch", "error", err)
		tlsServer.Close()
		return
	}

	br := bufio.NewReader(tlsServer)
	for {
		if h.tokens != nil {
			if auth, ok := ClientAuthFromContext(r.Context()); ok {
				if _, err := h.tokens.ValidateHash(auth.TokenHash); err != nil {
					// Mid-tunnel expiry/revocation: close TLS so client reconnects for outer 407.
					tlsServer.Close()
					return
				}
			}
		}

		req, err := http.ReadRequest(br)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				h.logger.Warn("MITM read request failed", "error", err)
			}
			tlsServer.Close()
			return
		}

		if isUpgradeRequest(req) {
			writeMITMError(tlsServer, http.StatusNotImplemented, "upgrade not supported")
			tlsServer.Close()
			return
		}

		if err := mitm.AssertInnerHostEqual(authority, req.Host); err != nil {
			h.logger.Warn("inner Host mismatch", "error", err)
			writeMITMError(tlsServer, http.StatusBadRequest, "bad request")
			tlsServer.Close()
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
			h.logger.Warn("inject failed", "error", err)
			writeMITMError(tlsServer, http.StatusForbidden, "blocked by policy")
			tlsServer.Close()
			return
		}

		resp, err := h.mitmTransport.RoundTrip(outReq)
		if err != nil {
			h.logger.Warn("MITM upstream failed", "error", err)
			writeMITMError(tlsServer, http.StatusBadGateway, "upstream request failed")
			tlsServer.Close()
			return
		}

		if err := resp.Write(tlsServer); err != nil {
			resp.Body.Close()
			tlsServer.Close()
			return
		}
		resp.Body.Close()

		if req.Close || resp.Close || !isKeepAlive(req, resp) {
			tlsServer.Close()
			return
		}
	}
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
	cred, err := h.creds.Fetch(ctx, credstore.Ref{
		CredentialID: res.CredentialID,
		TenantID:     res.TenantID,
		ClientID:     clientID,
		SecretField:  res.SecretField,
	})
	if err != nil {
		return err
	}
	return inject.Apply(req, res.Inject, cred.Secret)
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
