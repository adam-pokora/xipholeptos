package store

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// TokenMeta is the server-side record for an issued client token (hash only).
type TokenMeta struct {
	ClientID  string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// TokenStore persists SHA-256 hashes of opaque xip_ tokens.
type TokenStore interface {
	Put(hash string, meta TokenMeta) error
	Get(hash string) (TokenMeta, bool)
	Delete(hash string) error
	DeleteExpired(now time.Time) int
	// ListByClient returns hash → record for every token held by clientID.
	ListByClient(clientID string) map[string]TokenMeta
}

// HashToken returns the hex-encoded SHA-256 of the plaintext token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// MemoryTokenStore is a process-local TokenStore.
type MemoryTokenStore struct {
	mu   sync.RWMutex
	data map[string]TokenMeta
}

// NewMemoryTokenStore constructs an empty in-memory store.
func NewMemoryTokenStore() *MemoryTokenStore {
	return &MemoryTokenStore{data: make(map[string]TokenMeta)}
}

// Put stores or replaces a token hash record.
func (s *MemoryTokenStore) Put(hash string, meta TokenMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[hash] = meta
	return nil
}

// Get returns a token record if present (caller checks expiry).
func (s *MemoryTokenStore) Get(hash string) (TokenMeta, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	meta, ok := s.data[hash]
	return meta, ok
}

// Delete removes a token hash.
func (s *MemoryTokenStore) Delete(hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, hash)
	return nil
}

// ListByClient implements TokenStore.
func (s *MemoryTokenStore) ListByClient(clientID string) map[string]TokenMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]TokenMeta)
	for hash, meta := range s.data {
		if meta.ClientID == clientID {
			out[hash] = meta
		}
	}
	return out
}

// DeleteExpired removes entries with ExpiresAt <= now and returns the count removed.
func (s *MemoryTokenStore) DeleteExpired(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for hash, meta := range s.data {
		if !meta.ExpiresAt.After(now) {
			delete(s.data, hash)
			n++
		}
	}
	return n
}
