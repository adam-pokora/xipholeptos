package bootstrap_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"xipholeptos/internal/auth/bootstrap"
	"xipholeptos/internal/config"
)

const (
	testIssuer   = "https://kubernetes.default.svc"
	testAudience = "xipholeptos"
	testSubject  = "system:serviceaccount:team-a:svc"
)

type jwksServer struct {
	mu   sync.Mutex
	keys []map[string]string
	hits int
	srv  *httptest.Server
	ca   string
}

func newJWKSServer(t *testing.T, wantBearer string) *jwksServer {
	t.Helper()
	js := &jwksServer{}
	js.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantBearer != "" && r.Header.Get("Authorization") != "Bearer "+wantBearer {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		js.mu.Lock()
		defer js.mu.Unlock()
		js.hits++
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": js.keys})
	}))
	t.Cleanup(js.srv.Close)
	js.ca = filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: js.srv.Certificate().Raw})
	if err := os.WriteFile(js.ca, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return js
}

func (js *jwksServer) setKeys(keys ...map[string]string) {
	js.mu.Lock()
	defer js.mu.Unlock()
	js.keys = keys
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWK(kid string, k *rsa.PrivateKey) map[string]string {
	return map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWK(kid string, k *ecdsa.PrivateKey) map[string]string {
	x := make([]byte, 32)
	y := make([]byte, 32)
	k.X.FillBytes(x)
	k.Y.FillBytes(y)
	return map[string]string{"kty": "EC", "kid": kid, "crv": "P-256", "x": b64(x), "y": b64(y)}
}

func signJWT(t *testing.T, alg, kid string, key crypto.Signer, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	input := b64(hdr) + "." + b64(body)
	digest := sha256.Sum256([]byte(input))
	var sig []byte
	switch k := key.(type) {
	case *rsa.PrivateKey:
		s, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = s
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	}
	return input + "." + b64(sig)
}

func validClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": testIssuer,
		"aud": []string{testAudience, "other"},
		"sub": testSubject,
		"exp": now.Add(5 * time.Minute).Unix(),
		"nbf": now.Add(-time.Minute).Unix(),
	}
}

func newAuthenticator(t *testing.T, js *jwksServer, tokenFile string) bootstrap.Authenticator {
	t.Helper()
	a, err := bootstrap.New(config.BootstrapAuthConfig{
		Type:          "kubernetes_sa_jwt",
		Issuer:        testIssuer,
		Audience:      testAudience,
		JWKSURL:       js.srv.URL + "/openid/v1/jwks",
		JWKSCAFile:    js.ca,
		JWKSTokenFile: tokenFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func authWith(a bootstrap.Authenticator, jwt string) (string, error) {
	r := httptest.NewRequest(http.MethodPost, "/v1/tokens", nil)
	r.Header.Set("Authorization", "Bearer "+jwt)
	return a.Authenticate(context.Background(), r)
}

func TestKubernetesJWTVerification(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	tokenFile := filepath.Join(t.TempDir(), "sa-token")
	if err := os.WriteFile(tokenFile, []byte("reader-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	js := newJWKSServer(t, "reader-token")
	js.setKeys(rsaJWK("rsa1", rsaKey), ecJWK("ec1", ecKey))
	a := newAuthenticator(t, js, tokenFile)

	if id, err := authWith(a, signJWT(t, "RS256", "rsa1", rsaKey, validClaims())); err != nil || id != testSubject {
		t.Fatalf("RS256: id=%q err=%v", id, err)
	}
	if id, err := authWith(a, signJWT(t, "ES256", "ec1", ecKey, validClaims())); err != nil || id != testSubject {
		t.Fatalf("ES256: id=%q err=%v", id, err)
	}

	mutate := func(f func(map[string]any)) map[string]any {
		c := validClaims()
		f(c)
		return c
	}
	rejects := map[string]string{
		"wrong issuer":   signJWT(t, "RS256", "rsa1", rsaKey, mutate(func(c map[string]any) { c["iss"] = "https://evil" })),
		"wrong audience": signJWT(t, "RS256", "rsa1", rsaKey, mutate(func(c map[string]any) { c["aud"] = "other" })),
		"expired":        signJWT(t, "RS256", "rsa1", rsaKey, mutate(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() })),
		"no exp":         signJWT(t, "RS256", "rsa1", rsaKey, mutate(func(c map[string]any) { delete(c, "exp") })),
		"not yet valid":  signJWT(t, "RS256", "rsa1", rsaKey, mutate(func(c map[string]any) { c["nbf"] = time.Now().Add(time.Hour).Unix() })),
		"forged":         signJWT(t, "RS256", "rsa1", otherKey, validClaims()),
		"alg/key swap":   signJWT(t, "ES256", "rsa1", ecKey, validClaims()),
		"alg none": func() string {
			parts := strings.Split(signJWT(t, "RS256", "rsa1", rsaKey, validClaims()), ".")
			hdr, _ := json.Marshal(map[string]string{"alg": "none", "kid": "rsa1"})
			return b64(hdr) + "." + parts[1] + "."
		}(),
	}
	for name, jwt := range rejects {
		if id, err := authWith(a, jwt); err == nil {
			t.Errorf("%s: accepted as %q", name, id)
		}
	}
}

func TestKubernetesJWTKeyRotation(t *testing.T) {
	oldKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	newKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	js := newJWKSServer(t, "")
	js.setKeys(rsaJWK("old", oldKey))
	a := newAuthenticator(t, js, "")

	if _, err := authWith(a, signJWT(t, "RS256", "old", oldKey, validClaims())); err != nil {
		t.Fatal(err)
	}
	js.setKeys(rsaJWK("old", oldKey), rsaJWK("new", newKey))
	// Within the min refresh interval an unknown kid is rejected without refetching.
	if _, err := authWith(a, signJWT(t, "RS256", "new", newKey, validClaims())); err == nil {
		t.Fatal("unknown kid accepted before refresh window")
	}
	if js.hits != 1 {
		t.Fatalf("jwks hits=%d want 1", js.hits)
	}

	v, err := bootstrap.NewJWKSVerifier(config.BootstrapAuthConfig{
		Issuer: testIssuer, Audience: testAudience, JWKSURL: js.srv.URL, JWKSCAFile: js.ca,
	})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	v.SetNow(func() time.Time { return clock })
	js.setKeys(rsaJWK("old", oldKey))
	if _, err := v.Verify(context.Background(), signJWT(t, "RS256", "old", oldKey, validClaims())); err != nil {
		t.Fatal(err)
	}
	js.setKeys(rsaJWK("new", newKey))
	clock = clock.Add(time.Minute)
	if id, err := v.Verify(context.Background(), signJWT(t, "RS256", "new", newKey, validClaims())); err != nil || id != testSubject {
		t.Fatalf("rotated key after refresh window: id=%q err=%v", id, err)
	}
}

func TestKubernetesJWTConfigRequired(t *testing.T) {
	if _, err := bootstrap.New(config.BootstrapAuthConfig{Type: "kubernetes_sa_jwt", Audience: "x"}); err == nil {
		t.Fatal("expected error without issuer/jwks_url")
	}
}
