package store_test

import (
	"testing"
	"time"

	"xipholeptos/internal/store"
)

func TestMemoryTokenStoreExpiry(t *testing.T) {
	s := store.NewMemoryTokenStore()
	now := time.Now()
	_ = s.Put("h1", store.TokenMeta{ClientID: "a", ExpiresAt: now.Add(-time.Second)})
	_ = s.Put("h2", store.TokenMeta{ClientID: "b", ExpiresAt: now.Add(time.Hour)})
	n := s.DeleteExpired(now)
	if n != 1 {
		t.Fatalf("deleted=%d", n)
	}
	if _, ok := s.Get("h1"); ok {
		t.Fatal("h1 should be gone")
	}
	if _, ok := s.Get("h2"); !ok {
		t.Fatal("h2 should remain")
	}
}

func TestHashTokenStable(t *testing.T) {
	a := store.HashToken("xip_abc")
	b := store.HashToken("xip_abc")
	if a != b || len(a) != 64 {
		t.Fatalf("hash=%q", a)
	}
}
