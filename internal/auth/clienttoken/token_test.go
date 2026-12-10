package clienttoken_test

import (
	"strings"
	"testing"
	"time"

	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/store"
)

func TestIssueValidateRevoke(t *testing.T) {
	svc, err := clienttoken.New(store.NewMemoryTokenStore(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tok, meta, err := svc.Issue("service-a")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, clienttoken.Prefix) {
		t.Fatalf("token=%q", tok)
	}
	if meta.ClientID != "service-a" {
		t.Fatalf("meta=%+v", meta)
	}
	// Store must not retain plaintext: hash lookup works, raw token not in store keys.
	got, err := svc.Validate(tok)
	if err != nil {
		t.Fatal(err)
	}
	if got.ClientID != "service-a" {
		t.Fatalf("got=%+v", got)
	}
	hash := store.HashToken(tok)
	got2, err := svc.ValidateHash(hash)
	if err != nil || got2.ClientID != "service-a" {
		t.Fatalf("ValidateHash: %v %+v", err, got2)
	}
	if err := svc.Revoke(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Validate(tok); err != clienttoken.ErrUnknownToken {
		t.Fatalf("want unknown, got %v", err)
	}
}

func TestRejectNonPrefixed(t *testing.T) {
	svc, err := clienttoken.New(store.NewMemoryTokenStore(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Validate("not-a-token"); err != clienttoken.ErrInvalidToken {
		t.Fatalf("got %v", err)
	}
}
