package logging

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var sensitiveQueryInText = func() *regexp.Regexp {
	names := make([]string, 0, len(defaultSensitiveQuery))
	for n := range defaultSensitiveQuery {
		names = append(names, regexp.QuoteMeta(n))
	}
	sort.Strings(names)
	return regexp.MustCompile(`(?i)([?&](?:` + strings.Join(names, "|") + `)=)[^&\s"'#]*`)
}()

// redactHandler scrubs secrets from every record before it reaches the wrapped handler.
type redactHandler struct {
	inner slog.Handler
}

// NewRedactingHandler wraps h so messages and attribute values are passed through
// the redaction helpers (tokens, sensitive query params, sensitive headers).
func NewRedactingHandler(h slog.Handler) slog.Handler {
	return &redactHandler{inner: h}
}

func (h *redactHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *redactHandler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, RedactText(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(redactAttr(a))
		return true
	})
	return h.inner.Handle(ctx, out)
}

func (h *redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	red := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		red[i] = redactAttr(a)
	}
	return &redactHandler{inner: h.inner.WithAttrs(red)}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{inner: h.inner.WithGroup(name)}
}

// RedactText applies RedactString and masks sensitive query parameters embedded
// in free text (e.g. URLs inside error messages).
func RedactText(s string) string {
	s = RedactString(s)
	if strings.ContainsAny(s, "?&") {
		s = sensitiveQueryInText.ReplaceAllString(s, "${1}"+redacted)
	}
	return s
}

func redactAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, RedactText(v.String()))
	case slog.KindGroup:
		group := v.Group()
		red := make([]any, len(group))
		for i, g := range group {
			red[i] = redactAttr(g)
		}
		return slog.Group(a.Key, red...)
	case slog.KindAny:
		switch x := v.Any().(type) {
		case *url.URL:
			if x == nil {
				return a
			}
			return slog.String(a.Key, RedactText(RedactURL(x).String()))
		case http.Header:
			return slog.Any(a.Key, RedactHeaders(x))
		case error:
			return slog.String(a.Key, RedactText(x.Error()))
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}
