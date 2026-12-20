package logging

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestNewJSONLogger(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(Options{Writer: &buf})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	logger.Info("hello", "key", "value")
	output := buf.String()
	if !strings.Contains(output, "\"hello\"") {
		t.Fatalf("expected message in output: %q", output)
	}
}

func TestLoggerRedactsSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(Options{Writer: &buf})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	u, _ := url.Parse("https://api.example/v1?access_token=qsecret&page=2")
	h := http.Header{"Authorization": {"Bearer hsecret"}, "Accept": {"json"}}
	logger.Warn("issued xip_msgsecret",
		"url_string", "https://api.example/v1?api_key=ssecret&x=1",
		"url", u,
		"headers", h,
		"error", errors.New(`Get "https://v/x?token=esecret": dial failed (hvs.vaultsecret)`),
		slog.Group("g", "tok", "xip_groupsecret"),
	)
	out := buf.String()
	for _, secret := range []string{"msgsecret", "qsecret", "hsecret", "ssecret", "esecret", "vaultsecret", "groupsecret"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked: %s", secret, out)
		}
	}
	for _, keep := range []string{"page=2", "x=1", "json", "dial failed"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("expected %q preserved: %s", keep, out)
		}
	}
}

func TestNewFiltersDebug(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New(Options{Writer: &buf, Level: "info"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.Debug("hidden")
	if buf.Len() != 0 {
		t.Fatalf("expected debug log to be suppressed, got %q", buf.String())
	}

	logger, err = New(Options{Writer: &buf, Level: "debug", Format: "text"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.Debug("visible")
	if !strings.Contains(buf.String(), "visible") {
		t.Fatalf("expected debug log to be present")
	}
}
