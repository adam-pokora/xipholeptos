package clienttoken_test

import (
	"context"
	"testing"
	"time"

	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/store"
)

func TestStartCleanupPurgesExpired(t *testing.T) {
	st := store.NewMemoryTokenStore()
	svc, err := clienttoken.New(st, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Issue("a"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartCleanup(ctx, 10*time.Millisecond)

	deadline := time.Now().Add(2 * time.Second)
	for len(st.ListByClient("a")) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("expired token hash not purged")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
