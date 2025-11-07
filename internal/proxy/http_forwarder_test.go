package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"xipholeptos/internal/config"
)

type noopLogger struct{}

func (noopLogger) Debug(string, ...any) {}
func (noopLogger) Info(string, ...any)  {}
func (noopLogger) Warn(string, ...any)  {}
func (noopLogger) Error(string, ...any) {}

func TestForwarderHandleSuccess(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Connection"); got != "" {
			t.Fatalf("expected Connection header stripped, got %q", got)
		}
		if got := r.Header.Get("X-Forwarded-For"); got != "203.0.113.1" {
			t.Fatalf("unexpected X-Forwarded-For: %q", got)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Connection", "close")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	fwd, err := newForwarder(&config.Config{TLS: testTLSConfig}, noopLogger{})
	if err != nil {
		t.Fatalf("newForwarder: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, upstream.URL+"/resource", nil)
	req.RequestURI = upstream.URL + "/resource"
	req.RemoteAddr = "203.0.113.1:12345"
	req.Header.Set("Connection", "keep-alive")

	rec := httptest.NewRecorder()
	fwd.handle(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", rec.Code)
	}
	if body := rec.Body.String(); body != "ok" {
		t.Fatalf("unexpected body %q", body)
	}
	if got := rec.Header().Get("Connection"); got != "" {
		t.Fatalf("expected response Connection stripped, got %q", got)
	}
}

func TestForwarderHandleError(t *testing.T) {
	fwd, err := newForwarder(&config.Config{TLS: testTLSConfig}, noopLogger{})
	if err != nil {
		t.Fatalf("newForwarder: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	req.RequestURI = "http://127.0.0.1:1/"
	req.RemoteAddr = "198.51.100.2:54321"

	rec := httptest.NewRecorder()
	fwd.handle(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected bad gateway, got %d", rec.Code)
	}
}

func TestForwarderAppliesTransportConfig(t *testing.T) {
	cfg := &config.Config{
		TLS: testTLSConfig,
		Transport: config.TransportConfig{
			DialTimeout:         config.Milliseconds(2 * time.Second),
			KeepAlive:           config.Milliseconds(15 * time.Second),
			MaxIdleConns:        42,
			MaxIdleConnsPerHost: 7,
			IdleConnTimeout:     config.Milliseconds(45 * time.Second),
		},
	}

	fwd, err := newForwarder(cfg, noopLogger{})
	if err != nil {
		t.Fatalf("newForwarder: %v", err)
	}

	if fwd.dialer.Timeout != 2*time.Second {
		t.Fatalf("unexpected dial timeout %v", fwd.dialer.Timeout)
	}
	if fwd.dialer.KeepAlive != 15*time.Second {
		t.Fatalf("unexpected keepalive %v", fwd.dialer.KeepAlive)
	}
	if fwd.transport.MaxIdleConns != 42 {
		t.Fatalf("unexpected MaxIdleConns %d", fwd.transport.MaxIdleConns)
	}
	if fwd.transport.MaxIdleConnsPerHost != 7 {
		t.Fatalf("unexpected MaxIdleConnsPerHost %d", fwd.transport.MaxIdleConnsPerHost)
	}
	if fwd.transport.IdleConnTimeout != 45*time.Second {
		t.Fatalf("unexpected idle timeout %v", fwd.transport.IdleConnTimeout)
	}
}
