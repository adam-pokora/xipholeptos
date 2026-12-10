package proxy

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"xipholeptos/internal/config"
	"xipholeptos/internal/logging"
	"xipholeptos/internal/tlsconfig"
)

type forwarder struct {
	transport   *http.Transport
	dialer      *net.Dialer
	logger      logging.Logger
	tls         *tlsconfig.Builder
	injectApply func(ctx context.Context, req *http.Request) error
}

func newForwarder(cfg *config.Config, logger logging.Logger) (*forwarder, error) {
	tlsBuilder, err := tlsconfig.New(cfg.TLS)
	if err != nil {
		return nil, fmt.Errorf("tls config: %w", err)
	}

	transportCfg := cfg.Transport
	dialTimeout := transportCfg.DialTimeout.Duration()
	if dialTimeout == 0 {
		dialTimeout = 5 * time.Second
	}
	keepAlive := transportCfg.KeepAlive.Duration()
	if keepAlive == 0 {
		keepAlive = 30 * time.Second
	}
	idleTimeout := transportCfg.IdleConnTimeout.Duration()
	if idleTimeout == 0 {
		idleTimeout = 90 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: keepAlive,
	}

	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		DialContext:           dialer.DialContext,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSHandshakeTimeout:   dialTimeout,
		MaxIdleConns:          transportCfg.MaxIdleConns,
		MaxIdleConnsPerHost:   transportCfg.MaxIdleConnsPerHost,
		IdleConnTimeout:       idleTimeout,
		TLSClientConfig:       tlsBuilder.Client(),
	}

	if transport.MaxIdleConns == 0 {
		transport.MaxIdleConns = 100
	}
	if transport.MaxIdleConnsPerHost == 0 {
		transport.MaxIdleConnsPerHost = 10
	}

	return &forwarder{
		transport: transport,
		dialer:    dialer,
		logger:    logger,
		tls:       tlsBuilder,
	}, nil
}

func (f *forwarder) handle(w http.ResponseWriter, r *http.Request) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Host = r.URL.Host
	removeHopHeaders(outReq.Header)
	// Always strip proxy auth hop headers before upstream (independent of inject strip_incoming).
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")
	appendXForwardedFor(outReq.Header, r.RemoteAddr)

	if f.injectApply != nil {
		if err := f.injectApply(r.Context(), outReq); err != nil {
			status, msg := injectErrorStatus(err)
			f.logger.Warn("inject failed", "status", status, "error", err)
			http.Error(w, msg, status)
			return
		}
	}

	resp, err := f.transport.RoundTrip(outReq)
	if err != nil {
		f.logger.Error("forward request failed", "method", r.Method, "url", logging.RedactURL(r.URL).String(), "error", err)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	removeHopHeaders(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)

	if _, err := io.CopyBuffer(w, resp.Body, make([]byte, 32*1024)); err != nil {
		f.logger.Warn("streaming response failed", "error", err)
	}
}

func (f *forwarder) closeIdle() {
	if f.transport != nil {
		f.transport.CloseIdleConnections()
	}
}

func (f *forwarder) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if f.dialer == nil {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	return f.dialer.DialContext(ctx, network, address)
}

var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func removeHopHeaders(header http.Header) {
	for _, h := range hopHeaders {
		header.Del(h)
	}
	if values := header.Values("Connection"); len(values) > 0 {
		for _, v := range values {
			for _, token := range strings.Split(v, ",") {
				header.Del(strings.TrimSpace(token))
			}
		}
	}
}

func appendXForwardedFor(header http.Header, remoteAddr string) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if host == "" {
		return
	}
	if prior := header.Get("X-Forwarded-For"); prior != "" {
		header.Set("X-Forwarded-For", prior+", "+host)
		return
	}
	header.Set("X-Forwarded-For", host)
}

func copyHeaders(dst, src http.Header) {
	for k, values := range src {
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}
