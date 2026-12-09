package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"xipholeptos/internal/config"
	"xipholeptos/internal/filter"
)

type hijackResponseWriter struct {
	conn   net.Conn
	header http.Header
}

func (h *hijackResponseWriter) Header() http.Header {
	return h.header
}

func (h *hijackResponseWriter) Write(b []byte) (int, error) {
	return h.conn.Write(b)
}

func (h *hijackResponseWriter) WriteHeader(statusCode int) {}

func (h *hijackResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

func TestHandleConnectSuccess(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	received := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err == nil {
			received <- buf
		}
		_, _ = conn.Write([]byte("pong"))
	}()

	matcher, err := filter.New(config.AllowlistConfig{Hosts: config.Hosts(listener.Addr().String())})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	forwarder, err := newForwarder(&config.Config{TLS: testTLSConfig}, noopLogger{})
	if err != nil {
		t.Fatalf("forwarder: %v", err)
	}
	handler := &coreHandler{matcher: matcher, logger: noopLogger{}, forwarder: forwarder}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	req := &http.Request{
		Method:     http.MethodConnect,
		Host:       listener.Addr().String(),
		Header:     make(http.Header),
		RemoteAddr: "198.51.100.1:12345",
	}
	req = req.WithContext(context.Background())

	rw := &hijackResponseWriter{conn: serverConn, header: make(http.Header)}
	done := make(chan struct{})
	go func() {
		handler.handleConnect(rw, req)
		close(done)
	}()

	clientReader := bufio.NewReader(clientConn)
	line, err := clientReader.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("unexpected status line %q", line)
	}
	if _, err := clientReader.ReadString('\n'); err != nil {
		t.Fatalf("read blank line: %v", err)
	}

	if _, err := clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("write to proxy: %v", err)
	}

	select {
	case data := <-received:
		if string(data) != "ping" {
			t.Fatalf("upstream received %q", data)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("upstream did not receive data")
	}

	buf := make([]byte, 4)
	if _, err := io.ReadFull(clientReader, buf); err != nil {
		t.Fatalf("read from proxy: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("unexpected response %q", buf)
	}

	clientConn.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("handleConnect did not return")
	}
}

func TestHandleConnectDialFailure(t *testing.T) {
	matcher, err := filter.New(config.AllowlistConfig{Hosts: config.Hosts("127.0.0.1:1")})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	forwarder, err := newForwarder(&config.Config{TLS: testTLSConfig}, noopLogger{})
	if err != nil {
		t.Fatalf("forwarder: %v", err)
	}
	handler := &coreHandler{matcher: matcher, logger: noopLogger{}, forwarder: forwarder}

	req := &http.Request{
		Method:     http.MethodConnect,
		Host:       "127.0.0.1:1",
		Header:     make(http.Header),
		RemoteAddr: "198.51.100.2:12345",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.handleConnect(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected bad gateway, got %d", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "upstream connect failed") {
		t.Fatalf("unexpected body %q", body)
	}
}

func TestNewConfiguresHTTP2(t *testing.T) {
	cfg := &config.Config{
		Listen: config.ListenConfig{
			Address: "127.0.0.1",
			Port:    3128,
		},
		Allowlist: config.AllowlistConfig{
			Hosts: config.Hosts("example.com"),
		},
	}

	matcher, err := filter.New(cfg.Allowlist)
	if err != nil {
		t.Fatalf("filter: %v", err)
	}

	server, err := New(cfg, matcher, noopLogger{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if _, ok := server.httpServer.TLSNextProto["h2"]; !ok {
		t.Fatalf("expected http2 TLSNextProto entry")
	}
}

func TestHandleUpgradeWebSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "GET /chat HTTP/1.1") {
			return
		}
		for {
			l, err := reader.ReadString('\n')
			if err != nil || l == "\r\n" {
				break
			}
		}
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		buf := make([]byte, 2)
		if _, err := io.ReadFull(reader, buf); err == nil {
			received <- string(buf)
		}
		_, _ = conn.Write([]byte("ok"))
	}()

	matcher, err := filter.New(config.AllowlistConfig{Hosts: config.Hosts(listener.Addr().String())})
	if err != nil {
		t.Fatalf("filter: %v", err)
	}
	forwarder, err := newForwarder(&config.Config{TLS: testTLSConfig}, noopLogger{})
	if err != nil {
		t.Fatalf("forwarder: %v", err)
	}
	handler := &coreHandler{matcher: matcher, logger: noopLogger{}, forwarder: forwarder}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	u := &url.URL{Scheme: "http", Host: listener.Addr().String(), Path: "/chat"}
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        u,
		Header:     make(http.Header),
		Host:       u.Host,
		RemoteAddr: "203.0.113.10:4444",
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req = req.WithContext(context.Background())

	rw := &hijackResponseWriter{conn: serverConn, header: make(http.Header)}
	done := make(chan struct{})
	go func() {
		handler.handleUpgrade(rw, req)
		close(done)
	}()

	clientReader := bufio.NewReader(clientConn)
	line, err := clientReader.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	if !strings.HasPrefix(line, "HTTP/1.1 101") {
		t.Fatalf("unexpected upgrade status %q", line)
	}
	for {
		l, err := clientReader.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if l == "\r\n" {
			break
		}
	}

	if _, err := clientConn.Write([]byte("hi")); err != nil {
		t.Fatalf("write to proxy: %v", err)
	}

	select {
	case msg := <-received:
		if msg != "hi" {
			t.Fatalf("upstream received %q", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("upstream did not receive websocket data")
	}

	buf := make([]byte, 2)
	if _, err := io.ReadFull(clientReader, buf); err != nil {
		t.Fatalf("read response data: %v", err)
	}
	if string(buf) != "ok" {
		t.Fatalf("unexpected websocket payload %q", buf)
	}

	clientConn.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("handleUpgrade did not return")
	}
}
