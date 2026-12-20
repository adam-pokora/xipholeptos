package proxyauth

import (
	"encoding/base64"
	"net/http"
	"strings"

	"xipholeptos/internal/auth/clienttoken"
)

const (
	// DefaultRealm is used in Proxy-Authenticate challenges.
	DefaultRealm = "xipholeptos"
)

// ExtractToken parses Proxy-Authorization for Bearer xip_… or Basic user:xip_….
// Returns the plaintext xip_ token or empty if missing/malformed.
func ExtractToken(h http.Header) (token string, ok bool) {
	raw := strings.TrimSpace(h.Get("Proxy-Authorization"))
	if raw == "" {
		return "", false
	}
	parts := strings.SplitN(raw, " ", 2)
	if len(parts) != 2 {
		return "", false
	}
	scheme := strings.ToLower(parts[0])
	param := strings.TrimSpace(parts[1])
	switch scheme {
	case "bearer":
		if strings.HasPrefix(param, clienttoken.Prefix) {
			return param, true
		}
		return "", false
	case "basic":
		decoded, err := base64.StdEncoding.DecodeString(param)
		if err != nil {
			// try raw URL encoding variants? stick to StdEncoding
			decoded, err = base64.URLEncoding.DecodeString(param)
			if err != nil {
				return "", false
			}
		}
		cred := string(decoded)
		idx := strings.IndexByte(cred, ':')
		if idx < 0 {
			return "", false
		}
		password := cred[idx+1:]
		if strings.HasPrefix(password, clienttoken.Prefix) {
			return password, true
		}
		return "", false
	default:
		return "", false
	}
}

// WriteUnauthorized writes HTTP 407 with Basic and Bearer Proxy-Authenticate challenges.
func WriteUnauthorized(w http.ResponseWriter, realm string) {
	if realm == "" {
		realm = DefaultRealm
	}
	w.Header().Add("Proxy-Authenticate", `Basic realm="`+realm+`"`)
	w.Header().Add("Proxy-Authenticate", `Bearer realm="`+realm+`"`)
	w.Header().Set("Connection", "close")
	http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
}
