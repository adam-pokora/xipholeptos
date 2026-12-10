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

// TokenAPI serves client token issuance and management on the admin listener.
type TokenAPI struct {
	Tokens    *clienttoken.Service
	Bootstrap *bootstrap.Chain
	Logger    logging.Logger
	// AllowedClients optionally restricts minting to known client IDs.
	AllowedClients map[string]struct{}
}

type issueResponse struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	ClientID  string    `json:"client_id"`
}

// Register attaches token routes on mux.
func (a *TokenAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/clients/{client_id}/tokens", a.handleIssue)
	mux.HandleFunc("POST /v1/tokens", a.handleIssueSelf)
	mux.HandleFunc("GET /v1/clients/{client_id}/tokens", a.handleList)
	mux.HandleFunc("DELETE /v1/clients/{client_id}/tokens/{id}", a.handleRevoke)
}

func (a *TokenAPI) handleIssue(w http.ResponseWriter, r *http.Request) {
	clientID, ok := a.authorize(w, r, strings.TrimSpace(r.PathValue("client_id")))
	if ok {
		a.issue(w, clientID)
	}
}

func (a *TokenAPI) handleIssueSelf(w http.ResponseWriter, r *http.Request) {
	clientID, ok := a.authorize(w, r, "")
	if ok {
		a.issue(w, clientID)
	}
}

func (a *TokenAPI) handleList(w http.ResponseWriter, r *http.Request) {
	clientID, ok := a.authorize(w, r, strings.TrimSpace(r.PathValue("client_id")))
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Tokens []clienttoken.TokenInfo `json:"tokens"`
	}{Tokens: a.Tokens.List(clientID)})
}

func (a *TokenAPI) handleRevoke(w http.ResponseWriter, r *http.Request) {
	clientID, ok := a.authorize(w, r, strings.TrimSpace(r.PathValue("client_id")))
	if !ok {
		return
	}
	if err := a.Tokens.RevokeID(clientID, r.PathValue("id")); err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// authorize authenticates the caller and returns the client_id it may act for.
// Callers may only act on their own client_id; pathClientID "" means "self".
func (a *TokenAPI) authorize(w http.ResponseWriter, r *http.Request, pathClientID string) (string, bool) {
	if a.Bootstrap == nil || a.Tokens == nil {
		http.Error(w, "token API unavailable", http.StatusServiceUnavailable)
		return "", false
	}
	callerID, err := a.Bootstrap.Authenticate(r.Context(), r)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Info("admin bootstrap auth failed", "path", r.URL.Path, "error", err)
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return "", false
	}
	if pathClientID != "" && pathClientID != callerID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", false
	}
	if a.AllowedClients != nil {
		if _, ok := a.AllowedClients[callerID]; !ok {
			http.Error(w, "unknown client", http.StatusForbidden)
			return "", false
		}
	}
	return callerID, true
}

func (a *TokenAPI) issue(w http.ResponseWriter, clientID string) {
	plaintext, meta, err := a.Tokens.Issue(clientID)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("token issue failed", "error", err, "client_id", clientID)
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(issueResponse{
		ID:        store.HashToken(plaintext),
		Token:     plaintext,
		ExpiresAt: meta.ExpiresAt.UTC(),
		ClientID:  meta.ClientID,
	})
}
