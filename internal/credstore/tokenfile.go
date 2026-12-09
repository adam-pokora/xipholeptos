package credstore

import (
	"os"
	"strings"
	"sync"
	"time"
)

// TokenFile loads a Vault token from disk, re-reading on mtime change.
type TokenFile struct {
	path string

	mu          sync.RWMutex
	token       string
	modTime     time.Time
	lastCheck   time.Time
	minInterval time.Duration
}

// NewTokenFile creates a TokenFile watcher for path.
func NewTokenFile(path string) (*TokenFile, error) {
	tf := &TokenFile{path: path, minInterval: 2 * time.Second}
	if err := tf.Reload(); err != nil {
		return nil, err
	}
	return tf, nil
}

// Reload forces a re-read from disk (e.g. on SIGHUP).
func (t *TokenFile) Reload() error {
	info, err := os.Stat(t.path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(t.path)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(data))
	t.mu.Lock()
	t.token = token
	t.modTime = info.ModTime()
	t.lastCheck = time.Now()
	t.mu.Unlock()
	return nil
}

// SetToken updates the in-memory token (e.g. after renew-self). Does not write the file.
func (t *TokenFile) SetToken(token string) {
	t.mu.Lock()
	t.token = strings.TrimSpace(token)
	t.lastCheck = time.Now()
	t.mu.Unlock()
}

// Token returns the current token, refreshing if mtime changed (throttled).
func (t *TokenFile) Token() (string, error) {
	t.mu.RLock()
	path := t.path
	last := t.lastCheck
	mod := t.modTime
	tok := t.token
	interval := t.minInterval
	t.mu.RUnlock()

	now := time.Now()
	if now.Sub(last) < interval {
		return tok, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return tok, err
	}
	if info.ModTime().Equal(mod) {
		t.mu.Lock()
		t.lastCheck = now
		t.mu.Unlock()
		return tok, nil
	}
	if err := t.Reload(); err != nil {
		return tok, err
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.token, nil
}
