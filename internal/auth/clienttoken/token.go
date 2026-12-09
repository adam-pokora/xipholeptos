package clienttoken

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"xipholeptos/internal/store"
)

const (
	// Prefix is the required opaque token prefix.
	Prefix = "xip_"
	// RandomBytes is the entropy size before base64url encoding.
	RandomBytes = 32
)

var (
	// ErrInvalidToken is returned when the plaintext token format is wrong.
	ErrInvalidToken = errors.New("invalid client token")
	// ErrUnknownToken is returned when the hash is not in the store.
	ErrUnknownToken = errors.New("unknown client token")
	// ErrExpiredToken is returned when the token is past ExpiresAt or revoked.
	ErrExpiredToken = errors.New("expired client token")
)

// Service mints and validates opaque xip_ tokens.
type Service struct {
	store store.TokenStore
	ttl   time.Duration
	now   func() time.Time
}

// New constructs a Service. ttl must be > 0.
func New(ts store.TokenStore, ttl time.Duration) (*Service, error) {
	if ts == nil {
		return nil, errors.New("token store is required")
	}
	if ttl <= 0 {
		return nil, errors.New("token ttl must be > 0")
	}
	return &Service{store: ts, ttl: ttl, now: time.Now}, nil
}

// Issue creates a new plaintext token for clientID and stores only its hash.
func (s *Service) Issue(clientID string) (plaintext string, meta store.TokenMeta, err error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return "", store.TokenMeta{}, errors.New("client_id is required")
	}
	raw := make([]byte, RandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", store.TokenMeta{}, fmt.Errorf("generate token: %w", err)
	}
	plaintext = Prefix + base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	meta = store.TokenMeta{
		ClientID:  clientID,
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}
	hash := store.HashToken(plaintext)
	if err := s.store.Put(hash, meta); err != nil {
		return "", store.TokenMeta{}, err
	}
	return plaintext, meta, nil
}

// Validate checks a plaintext xip_ token and returns its metadata.
func (s *Service) Validate(plaintext string) (store.TokenMeta, error) {
	plaintext = strings.TrimSpace(plaintext)
	if !strings.HasPrefix(plaintext, Prefix) {
		return store.TokenMeta{}, ErrInvalidToken
	}
	hash := store.HashToken(plaintext)
	meta, ok := s.store.Get(hash)
	if !ok {
		return store.TokenMeta{}, ErrUnknownToken
	}
	if !meta.ExpiresAt.After(s.now()) {
		return store.TokenMeta{}, ErrExpiredToken
	}
	return meta, nil
}

// ValidateHash re-checks a previously bound token hash (mid-tunnel).
func (s *Service) ValidateHash(hash string) (store.TokenMeta, error) {
	hash = strings.TrimSpace(hash)
	if hash == "" {
		return store.TokenMeta{}, ErrInvalidToken
	}
	meta, ok := s.store.Get(hash)
	if !ok {
		return store.TokenMeta{}, ErrUnknownToken
	}
	if !meta.ExpiresAt.After(s.now()) {
		return store.TokenMeta{}, ErrExpiredToken
	}
	return meta, nil
}

// Revoke removes a plaintext token from the store.
func (s *Service) Revoke(plaintext string) error {
	return s.store.Delete(store.HashToken(strings.TrimSpace(plaintext)))
}
