package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xipholeptos/internal/admin"
	"xipholeptos/internal/auth/bootstrap"
	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/store"
)

type fixedBootstrap struct {
	id string
}

func (f fixedBootstrap) Name() string { return "fixed" }
func (f fixedBootstrap) Authenticate(ctx context.Context, r *http.Request) (string, error) {
	_ = ctx
	_ = r
	return f.id, nil
}

func TestIssueToken(t *testing.T) {
	tokens, err := clienttoken.New(store.NewMemoryTokenStore(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	api := &admin.TokenAPI{
		Tokens:    tokens,
		Bootstrap: bootstrap.NewTestChain(fixedBootstrap{id: "service-a"}),
	}
	mux := http.NewServeMux()
	api.Register(mux)

	req := httptest.NewRequest(http.MethodPost, "/v1/clients/service-a/tokens", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("code=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Token    string `json:"token"`
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.ClientID != "service-a" || !strings.HasPrefix(resp.Token, "xip_") {
		t.Fatalf("resp=%+v", resp)
	}

	// Caller may not mint for a different client_id.
	req = httptest.NewRequest(http.MethodPost, "/v1/clients/other/tokens", nil)
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("code=%d want 403", rr.Code)
	}
}

func TestListAndRevokeTokens(t *testing.T) {
	tokens, err := clienttoken.New(store.NewMemoryTokenStore(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	otherTok, _, err := tokens.Issue("other")
	if err != nil {
		t.Fatal(err)
	}
	api := &admin.TokenAPI{Tokens: tokens, Bootstrap: bootstrap.NewTestChain(fixedBootstrap{id: "service-a"})}
	mux := http.NewServeMux()
	api.Register(mux)

	do := func(method, path string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(method, path, nil))
		return rr
	}

	rr := do(http.MethodPost, "/v1/tokens")
	var issued struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&issued); err != nil || issued.ID != store.HashToken(issued.Token) {
		t.Fatalf("issued=%+v err=%v", issued, err)
	}

	rr = do(http.MethodGet, "/v1/clients/service-a/tokens")
	var list struct {
		Tokens []clienttoken.TokenInfo `json:"tokens"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&list); err != nil || len(list.Tokens) != 1 || list.Tokens[0].ID != issued.ID {
		t.Fatalf("code=%d list=%+v err=%v", rr.Code, list, err)
	}

	if rr := do(http.MethodGet, "/v1/clients/other/tokens"); rr.Code != http.StatusForbidden {
		t.Fatalf("list other: code=%d want 403", rr.Code)
	}
	if rr := do(http.MethodDelete, "/v1/clients/service-a/tokens/"+store.HashToken(otherTok)); rr.Code != http.StatusNotFound {
		t.Fatalf("revoke other's token: code=%d want 404", rr.Code)
	}
	if rr := do(http.MethodDelete, "/v1/clients/service-a/tokens/"+issued.ID); rr.Code != http.StatusNoContent {
		t.Fatalf("revoke: code=%d", rr.Code)
	}
	if _, err := tokens.Validate(issued.Token); err == nil {
		t.Fatal("token still valid after revoke")
	}
	if _, err := tokens.Validate(otherTok); err != nil {
		t.Fatalf("other client's token affected: %v", err)
	}
}
