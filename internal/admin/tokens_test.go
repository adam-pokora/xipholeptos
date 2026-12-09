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
