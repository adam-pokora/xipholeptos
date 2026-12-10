package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"

	"crypto/tls"
	"crypto/x509"

	"xipholeptos/internal/auth/bootstrap"
	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/auth/proxyauth"
	"xipholeptos/internal/config"
	"xipholeptos/internal/credstore"
	"xipholeptos/internal/filter"
	"xipholeptos/internal/inject"
	"xipholeptos/internal/logging"
	"xipholeptos/internal/metrics"
	"xipholeptos/internal/mitm"
	"xipholeptos/internal/store"
)

// Server owns the lifecycle of the HTTP proxy listener.
type Server struct {
	cfg           *config.Config
	matcher       *filter.Matcher
	logger        logging.Logger
	httpServer    *http.Server
	forwarder     *forwarder
	metrics       *metrics.Recorder
	adminSrvs     []*http.Server
	tokens        *clienttoken.Service
	adminRegister func(*http.ServeMux)
	mitmAuth      *mitm.Authority
	mitmPolicy    *filter.MITMPolicy
	creds         credstore.Fetcher
	inject        *inject.Engine
}

// Option configures optional Server dependencies.
type Option func(*Server)

// WithTokenService enables per-client proxy authentication (407 on failure).
func WithTokenService(tokens *clienttoken.Service) Option {
	return func(s *Server) {
		s.tokens = tokens
	}
}

// WithAdminRegister adds routes to the admin mux (alongside /metrics).
func WithAdminRegister(fn func(*http.ServeMux)) Option {
	return func(s *Server) {
		s.adminRegister = fn
	}
}

// WithMITM enables CONNECT MITM using the given authority and policy.
func WithMITM(auth *mitm.Authority, policy *filter.MITMPolicy) Option {
	return func(s *Server) {
		s.mitmAuth = auth
		s.mitmPolicy = policy
	}
}

// WithCredentialFetcher sets the secret backend used for injection.
func WithCredentialFetcher(f credstore.Fetcher) Option {
	return func(s *Server) {
		s.creds = f
	}
}

// WithInjectEngine sets the upstream inject rule engine.
func WithInjectEngine(e *inject.Engine) Option {
	return func(s *Server) {
		s.inject = e
	}
}

// New constructs a proxy Server from configuration, matcher, and logger.
func New(cfg *config.Config, matcher *filter.Matcher, logger logging.Logger, opts ...Option) (*Server, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	if matcher == nil {
		return nil, errors.New("matcher is required")
	}
	if logger == nil {
		return nil, errors.New("logger is required")
	}

	addr := net.JoinHostPort(cfg.Listen.Address, strconv.Itoa(cfg.Listen.Port))

	forwarder, err := newForwarder(cfg, logger)
	if err != nil {
		return nil, fmt.Errorf("initialise forwarder: %w", err)
	}

	var metricsRecorder *metrics.Recorder
	if cfg.Metrics.Enabled {
		metricsRecorder = metrics.NewRecorder()
	}

	s := &Server{
		cfg:       cfg,
		matcher:   matcher,
		logger:    logger,
		forwarder: forwarder,
		metrics:   metricsRecorder,
	}
	for _, opt := range opts {
		opt(s)
	}

	var mitmTransport *http.Transport
	if s.mitmAuth != nil {
		tlsClient := &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		}
		mitmTransport = &http.Transport{
			Proxy:               nil,
			ForceAttemptHTTP2:   false,
			TLSClientConfig:     tlsClient,
			TLSHandshakeTimeout: 10 * time.Second,
		}
	}

	handler := &coreHandler{
		matcher:       matcher,
		logger:        logger,
		forwarder:     forwarder,
		metrics:       metricsRecorder,
		tokens:        s.tokens,
		authRequired:  cfg.ClientAuth.Enabled && s.tokens != nil,
		mitm:          s.mitmAuth,
		mitmPolicy:    s.mitmPolicy,
		creds:         s.creds,
		inject:        s.inject,
		mitmTransport: mitmTransport,
	}
	forwarder.injectApply = handler.applyInject

	server := &http.Server{
		Addr:         addr,
		Handler:      handler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	if err := http2.ConfigureServer(server, &http2.Server{}); err != nil {
		return nil, fmt.Errorf("configure http2: %w", err)
	}

	s.httpServer = server
	return s, nil
}

// Run starts the proxy server and blocks until the context is cancelled or an error occurs.
func (s *Server) Run(ctx context.Context) error {
	listener, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.httpServer.Addr, err)
	}

	s.logger.Info("proxy listening", "address", listener.Addr().String())

	s.httpServer.BaseContext = func(net.Listener) context.Context {
		return ctx
	}

	if err := s.startAdmin(ctx); err != nil {
		listener.Close()
		s.stopAdmin()
		return err
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- s.httpServer.Serve(listener)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
			s.logger.Error("proxy shutdown failed", "error", err)
			return err
		}
		<-serveErr
		s.forwarder.closeIdle()
		s.stopAdmin()
		s.logger.Info("proxy shutdown complete")
		return nil
	case err := <-serveErr:
		s.forwarder.closeIdle()
		s.stopAdmin()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

type coreHandler struct {
	matcher       *filter.Matcher
	logger        logging.Logger
	forwarder     *forwarder
	metrics       *metrics.Recorder
	tokens        *clienttoken.Service
	authRequired  bool
	mitm          *mitm.Authority
	mitmPolicy    *filter.MITMPolicy
	creds         credstore.Fetcher
	inject        *inject.Engine
	mitmTransport *http.Transport
}

func (h *coreHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.authRequired {
		auth, ok := h.authenticate(w, r)
		if !ok {
			return
		}
		r = r.WithContext(WithClientAuth(r.Context(), auth))
	}

	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}

	if r.URL == nil || r.URL.Scheme == "" || r.URL.Host == "" {
		h.logger.Warn("rejecting non-absolute request", "method", r.Method, "request_uri", r.RequestURI)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	if !h.matcher.AllowURL(r.URL) {
		h.logger.Warn("request blocked by allowlist", "scheme", r.URL.Scheme, "host", r.URL.Host)
		if h.metrics != nil {
			h.metrics.RecordHTTPDenied()
		}
		http.Error(w, "blocked by policy", http.StatusForbidden)
		return
	}

	// WebSocket / HTTP upgrades are deferred in v1.
	if isUpgradeRequest(r) {
		http.Error(w, "upgrade not supported", http.StatusNotImplemented)
		return
	}

	if h.metrics != nil {
		h.metrics.RecordHTTPAllowed()
	}

	h.forwarder.handle(w, r)
}

func (h *coreHandler) authenticate(w http.ResponseWriter, r *http.Request) (ClientAuth, bool) {
	plaintext, ok := proxyauth.ExtractToken(r.Header)
	if !ok {
		proxyauth.WriteUnauthorized(w, proxyauth.DefaultRealm)
		return ClientAuth{}, false
	}
	meta, err := h.tokens.Validate(plaintext)
	if err != nil {
		proxyauth.WriteUnauthorized(w, proxyauth.DefaultRealm)
		return ClientAuth{}, false
	}
	return ClientAuth{
		ClientID:  meta.ClientID,
		TokenHash: store.HashToken(plaintext),
		ExpiresAt: meta.ExpiresAt,
	}, true
}

func (h *coreHandler) handleConnect(w http.ResponseWriter, r *http.Request) {
	authority := r.Host
	if authority == "" {
		authority = r.URL.Host
	}
	if authority == "" {
		h.logger.Warn("CONNECT missing authority", "request_uri", r.RequestURI)
		if h.metrics != nil {
			h.metrics.RecordCONNECTDenied()
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !h.matcher.AllowConnect(authority) {
		h.logger.Warn("CONNECT blocked by allowlist", "authority", authority)
		if h.metrics != nil {
			h.metrics.RecordCONNECTDenied()
		}
		http.Error(w, "blocked by policy", http.StatusForbidden)
		return
	}

	if h.metrics != nil {
		h.metrics.RecordCONNECTAllowed()
	}

	useMITM := h.mitm != nil && h.mitmPolicy != nil && h.mitmPolicy.Enabled(authority)
	if useMITM {
		h.handleConnectMITM(w, r, authority)
		return
	}
	h.handleConnectOpaque(w, r, authority)
}

func (h *coreHandler) handleConnectOpaque(w http.ResponseWriter, r *http.Request, authority string) {
	ctx := r.Context()
	upstream, err := h.forwarder.dialContext(ctx, "tcp", authority)
	if err != nil {
		h.logger.Warn("CONNECT upstream dial failed", "authority", authority, "error", err)
		http.Error(w, "upstream connect failed", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		h.logger.Error("response writer does not support hijacking")
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	clientConn, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		h.logger.Error("CONNECT hijack failed", "authority", authority, "error", err)
		return
	}

	if err := sendConnectEstablished(buf); err != nil {
		h.logger.Warn("failed to send CONNECT response", "authority", authority, "error", err)
		clientConn.Close()
		upstream.Close()
		return
	}

	clientReader := io.Reader(clientConn)
	if buf.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(buf.Reader, clientConn)
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(upstream, clientReader)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, upstream)
		errCh <- err
	}()

	var copyErr error
	select {
	case copyErr = <-errCh:
	case <-ctx.Done():
		copyErr = ctx.Err()
	}

	clientConn.Close()
	upstream.Close()
	if err := <-errCh; err != nil && copyErr == nil {
		copyErr = err
	}

	if copyErr != nil && copyErr != context.Canceled && !errors.Is(copyErr, io.EOF) {
		h.logger.Warn("CONNECT tunnel closed with error", "authority", authority, "error", copyErr)
	}
}

func sendConnectEstablished(buf *bufio.ReadWriter) error {
	if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return err
	}
	return buf.Flush()
}

func (h *coreHandler) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	address, err := resolveAddress(r.URL)
	if err != nil {
		h.logger.Warn("upgrade address resolution failed", "url", logging.RedactURL(r.URL).String(), "error", err)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	ctx := r.Context()
	upstream, err := h.forwarder.dialContext(ctx, "tcp", address)
	if err != nil {
		h.logger.Warn("upgrade upstream dial failed", "address", address, "error", err)
		http.Error(w, "upstream connect failed", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		h.logger.Error("response writer does not support hijacking for upgrade")
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		h.logger.Error("upgrade hijack failed", "error", err)
		return
	}

	outReq := r.Clone(ctx)
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")

	if err := outReq.Write(upstream); err != nil {
		h.writeUpgradeError(clientBuf, http.StatusBadGateway, "upstream write failed")
		clientConn.Close()
		upstream.Close()
		return
	}

	upstreamReader := bufio.NewReader(upstream)
	resp, err := http.ReadResponse(upstreamReader, outReq)
	if err != nil {
		h.writeUpgradeError(clientBuf, http.StatusBadGateway, "upstream handshake failed")
		clientConn.Close()
		upstream.Close()
		return
	}

	if err := resp.Write(clientBuf); err != nil {
		h.logger.Warn("failed to forward upgrade response", "error", err)
		clientConn.Close()
		upstream.Close()
		return
	}
	if err := clientBuf.Flush(); err != nil {
		h.logger.Warn("failed to flush upgrade response", "error", err)
		clientConn.Close()
		upstream.Close()
		return
	}

	clientReader := io.Reader(clientConn)
	if clientBuf.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(clientBuf.Reader, clientConn)
	}
	upstreamStream := io.Reader(upstream)
	if upstreamReader.Buffered() > 0 {
		upstreamStream = io.MultiReader(upstreamReader, upstream)
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(upstream, clientReader)
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, upstreamStream)
		errCh <- err
	}()

	var copyErr error
	select {
	case copyErr = <-errCh:
	case <-ctx.Done():
		copyErr = ctx.Err()
	}

	clientConn.Close()
	upstream.Close()
	if err := <-errCh; err != nil && copyErr == nil {
		copyErr = err
	}

	if copyErr != nil && copyErr != context.Canceled && !errors.Is(copyErr, io.EOF) {
		h.logger.Warn("upgrade tunnel closed with error", "address", address, "error", copyErr)
	}
}

func (h *coreHandler) writeUpgradeError(buf *bufio.ReadWriter, status int, message string) {
	if buf == nil {
		return
	}
	fmt.Fprintf(buf, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n%s", status, http.StatusText(status), len(message), message)
	_ = buf.Flush()
}

func isUpgradeRequest(r *http.Request) bool {
	connection := strings.ToLower(r.Header.Get("Connection"))
	if !strings.Contains(connection, "upgrade") {
		return false
	}
	return r.Header.Get("Upgrade") != ""
}

func resolveAddress(u *url.URL) (string, error) {
	if u == nil {
		return "", errors.New("nil url")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http", "ws":
			port = "80"
		case "https", "wss":
			port = "443"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port), nil
}

// startAdmin binds the admin listeners (TCP, optionally TLS; unix socket for peercred).
// Bind and certificate errors are returned so misconfiguration fails startup.
func (s *Server) startAdmin(ctx context.Context) error {
	needAdmin := (s.metrics != nil && s.cfg.Metrics.Enabled) || s.adminRegister != nil
	if !needAdmin {
		return nil
	}
	hasTCP := s.cfg.Listen.AdminAddress != "" && s.cfg.Listen.AdminPort != 0
	hasUnix := s.cfg.Listen.AdminUnixSocket != ""
	if !hasTCP && !hasUnix {
		s.logger.Warn("admin listener not configured")
		return nil
	}

	mux := http.NewServeMux()
	if s.metrics != nil && s.cfg.Metrics.Enabled {
		mux.Handle("/metrics", s.metrics.Handler())
	}
	if s.adminRegister != nil {
		s.adminRegister(mux)
	}
	newServer := func() *http.Server {
		return &http.Server{
			Handler:      mux,
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
			BaseContext:  func(net.Listener) context.Context { return ctx },
		}
	}

	if hasTCP {
		addr := net.JoinHostPort(s.cfg.Listen.AdminAddress, strconv.Itoa(s.cfg.Listen.AdminPort))
		srv := newServer()
		var tlsCfg *tls.Config
		if s.cfg.Listen.AdminTLS.Enabled() {
			cfg, err := s.adminTLSConfig()
			if err != nil {
				return err
			}
			tlsCfg = cfg
			srv.TLSConfig = cfg
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("admin listen on %s: %w", addr, err)
		}
		s.adminSrvs = append(s.adminSrvs, srv)
		go func() {
			var err error
			if tlsCfg != nil {
				err = srv.ServeTLS(ln, "", "")
			} else {
				err = srv.Serve(ln)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("admin server error", "error", err)
			}
		}()
		s.logger.Info("admin listening", "address", ln.Addr().String(), "tls", tlsCfg != nil)
	}

	if hasUnix {
		path := s.cfg.Listen.AdminUnixSocket
		if err := removeStaleSocket(path); err != nil {
			return err
		}
		ln, err := net.Listen("unix", path)
		if err != nil {
			return fmt.Errorf("admin listen on unix %s: %w", path, err)
		}
		// Callers authenticate by SO_PEERCRED; group access controls who may connect.
		if err := os.Chmod(path, 0o660); err != nil {
			ln.Close()
			return fmt.Errorf("chmod admin socket: %w", err)
		}
		srv := newServer()
		srv.ConnContext = bootstrap.ContextWithConn
		s.adminSrvs = append(s.adminSrvs, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("admin unix server error", "error", err)
			}
		}()
		s.logger.Info("admin listening", "unix_socket", path)
	}
	return nil
}

func (s *Server) adminTLSConfig() (*tls.Config, error) {
	at := s.cfg.Listen.AdminTLS
	cert, err := tls.LoadX509KeyPair(at.CertFile, at.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("admin_tls keypair: %w", err)
	}
	cfg := s.forwarder.tls.Server()
	cfg.Certificates = []tls.Certificate{cert}
	if at.ClientCAFile != "" {
		pemBytes, err := os.ReadFile(at.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("admin_tls client_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("admin_tls client_ca_file: no certificates")
		}
		cfg.ClientCAs = pool
		// Optional so non-mTLS bootstrap (JWT) callers can still connect; presented certs must verify.
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return cfg, nil
}

func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("admin socket %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("admin socket path %s exists and is not a socket", path)
	}
	return os.Remove(path)
}

func (s *Server) stopAdmin() {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range s.adminSrvs {
		if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Warn("admin server shutdown error", "error", err)
		}
	}
	s.adminSrvs = nil
	if p := s.cfg.Listen.AdminUnixSocket; p != "" {
		_ = removeStaleSocket(p)
	}
}
