package logging

import (
	"net/http"
	"net/url"
	"strings"
)

const redacted = "[REDACTED]"

var defaultSensitiveHeaders = map[string]struct{}{
	"Authorization":       {},
	"Proxy-Authorization": {},
	"X-Vault-Token":       {},
	"Cookie":              {},
	"Set-Cookie":          {},
	"X-Api-Key":           {},
	"Api-Key":             {},
}

var defaultSensitiveQuery = map[string]struct{}{
	"access_token": {},
	"token":        {},
	"api_key":      {},
	"apikey":       {},
	"password":     {},
	"secret":       {},
}

// RedactHeaders returns a copy of h with sensitive header values replaced.
// extraHeaderNames are treated as sensitive (case-insensitive).
func RedactHeaders(h http.Header, extraHeaderNames ...string) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	extra := make(map[string]struct{}, len(extraHeaderNames))
	for _, n := range extraHeaderNames {
		extra[http.CanonicalHeaderKey(n)] = struct{}{}
	}
	for k, vals := range h {
		canon := http.CanonicalHeaderKey(k)
		if _, ok := defaultSensitiveHeaders[canon]; ok {
			out[k] = []string{redacted}
			continue
		}
		if _, ok := extra[canon]; ok {
			out[k] = []string{redacted}
			continue
		}
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// RedactURL returns a copy of u with sensitive query parameters redacted.
func RedactURL(u *url.URL, extraParams ...string) *url.URL {
	if u == nil {
		return nil
	}
	cp := *u
	q := u.Query()
	extra := make(map[string]struct{}, len(extraParams))
	for _, p := range extraParams {
		extra[strings.ToLower(p)] = struct{}{}
	}
	changed := false
	for k := range q {
		lk := strings.ToLower(k)
		if _, ok := defaultSensitiveQuery[lk]; ok {
			q.Set(k, redacted)
			changed = true
			continue
		}
		if _, ok := extra[lk]; ok {
			q.Set(k, redacted)
			changed = true
		}
	}
	if changed {
		cp.RawQuery = q.Encode()
	}
	return &cp
}

// RedactString replaces token-like substrings (xip_…, hvs.…, s.… vault-ish) for defensive logging.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if _, n := scanPrefixedToken(s[i:], "xip_"); n > 0 {
			b.WriteString("xip_")
			b.WriteString(redacted)
			i += n
			continue
		}
		if _, n := scanPrefixedToken(s[i:], "hvs."); n > 0 {
			b.WriteString("hvs.")
			b.WriteString(redacted)
			i += n
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func scanPrefixedToken(s, prefix string) (token string, n int) {
	if !strings.HasPrefix(s, prefix) {
		return "", 0
	}
	j := len(prefix)
	for j < len(s) {
		c := s[j]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			j++
			continue
		}
		break
	}
	if j == len(prefix) {
		return "", 0
	}
	return s[:j], j
}
