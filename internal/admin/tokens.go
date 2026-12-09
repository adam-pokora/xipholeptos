package admin

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"xipholeptos/internal/auth/bootstrap"
	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/logging"
	"xipholeptos/internal/store"
)

// TokenAPI serves client token issuance on the admin listener.
type TokenAPI struct {
	Tokens    *clienttoken.Service
	Bootstrap *bootstrap.Chain
	Logger    logging.Logger
	// AllowedClients optionally restricts minting to known client IDs.
	AllowedClients map[string]struct{}
}

type issueResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	ClientID  string    `json:"client_id"`
}

// Register attaches token routes on mux.
func (a *TokenAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/clients/{client_id}/tokens", a.handleIssue)
	mux.HandleFunc("POST /v1/tokens", a.handleIssueSelf)
}

func (a *TokenAPI) handleIssue(w http.ResponseWriter, r *http.Request) {
	clientID := strings.TrimSpace(r.PathValue("client_id"))
	a.issueFor(w, r, clientID, true)
}

func (a *TokenAPI) handleIssueSelf(w http.ResponseWriter, r *http.Request) {
	a.issueFor(w, r, "", false)
}

func (a *TokenAPI) issueFor(w http.ResponseWriter, r *http.Request, pathClientID string, pathRequired bool) {
	if a.Bootstrap == nil || a.Tokens == nil {
		http.Error(w, "token API unavailable", http.StatusServiceUnavailable)
		return
	}
	callerID, err := a.Bootstrap.Authenticate(r.Context(), r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	clientID := pathClientID
	if !pathRequired || clientID == "" {
		clientID = callerID
	}
	if clientID != callerID {
		// Callers may only mint for their own client_id.
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if a.AllowedClients != nil {
		if _, ok := a.AllowedClients[clientID]; !ok {
			http.Error(w, "unknown client", http.StatusForbidden)
			return
		}
	}

	plaintext, meta, err := a.Tokens.Issue(clientID)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("token issue failed", "error", err, "client_id", clientID)
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = store.HashToken(plaintext) // ensure hash helper linked; do not log plaintext

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(issueResponse{
		Token:     plaintext,
		ExpiresAt: meta.ExpiresAt.UTC(),
		ClientID:  meta.ClientID,
	})
}
