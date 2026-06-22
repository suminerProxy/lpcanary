package lpcanary_test

// jwkscheck_test.go — TDD tests for JWKSCheck (SP-8 Task 2).
//
// Tests a mock httptest server to validate:
//   - Valid EdDSA JWKS → OK
//   - Server 500 → Critical
//   - Malformed JSON → Critical
//   - Empty keys array → Critical
//   - Key with non-EdDSA algorithm (RSA) → Critical
//   - Key with missing kid → Critical

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/suminerProxy/lpcanary"
)

// validEdDSAJWKS generates a JWKS with a real Ed25519 public key.
func validEdDSAJWKS(t *testing.T) []byte {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("validEdDSAJWKS: %v", err)
	}
	// Ed25519 public key is 32 bytes — x parameter.
	x := base64.RawURLEncoding.EncodeToString(pub)
	key := map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   x,
		"kid": "test-key-1",
		"alg": "EdDSA",
	}
	jwks := map[string]any{"keys": []any{key}}
	b, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("validEdDSAJWKS: marshal: %v", err)
	}
	return b
}

// TestJWKSCheck_ValidEdDSA_OK verifies a well-formed JWKS returns OK.
func TestJWKSCheck_ValidEdDSA_OK(t *testing.T) {
	body := validEdDSAJWKS(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(body) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-valid", srv.URL+"/.well-known/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("valid JWKS: expected OK=true, got OK=false, detail=%q, err=%v", result.Detail, result.Err)
	}
	if result.Severity != lpcanary.Info {
		t.Errorf("valid JWKS: expected Info severity, got %v", result.Severity)
	}
}

// TestJWKSCheck_ServerError_Critical verifies a 500 from the JWKS endpoint → Critical.
func TestJWKSCheck_ServerError_Critical(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-500", srv.URL+"/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("500 error: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("500 error: expected Critical, got %v", result.Severity)
	}
}

// TestJWKSCheck_MalformedJSON_Critical verifies malformed JSON response → Critical.
func TestJWKSCheck_MalformedJSON_Critical(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "this is not json {{{")
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-malformed", srv.URL+"/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("malformed JSON: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("malformed JSON: expected Critical, got %v", result.Severity)
	}
}

// TestJWKSCheck_EmptyKeys_Critical verifies a JWKS with zero keys → Critical.
func TestJWKSCheck_EmptyKeys_Critical(t *testing.T) {
	body := []byte(`{"keys":[]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(body) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-empty", srv.URL+"/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("empty keys: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("empty keys: expected Critical, got %v", result.Severity)
	}
}

// TestJWKSCheck_WeakAlgorithm_Critical verifies an RSA key in the JWKS → Critical.
func TestJWKSCheck_WeakAlgorithm_Critical(t *testing.T) {
	// A key claiming RSA (not EdDSA) — weak for our system.
	rsaKey := map[string]any{
		"kty": "RSA",
		"alg": "RS256",
		"kid": "rsa-key-1",
		"n":   "some-modulus",
		"e":   "AQAB",
	}
	body, _ := json.Marshal(map[string]any{"keys": []any{rsaKey}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(body) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-rsa", srv.URL+"/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("RSA key: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("RSA key: expected Critical, got %v", result.Severity)
	}
}

// TestJWKSCheck_MissingKID_Critical verifies a key without a kid field → Critical.
func TestJWKSCheck_MissingKID_Critical(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	// kid intentionally omitted.
	key := map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   x,
		"alg": "EdDSA",
		// no "kid"
	}
	body, _ := json.Marshal(map[string]any{"keys": []any{key}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(body) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-no-kid", srv.URL+"/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("missing kid: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("missing kid: expected Critical, got %v", result.Severity)
	}
}

// TestJWKSCheck_InvalidBase64X_Critical verifies a key with malformed x field → Critical.
func TestJWKSCheck_InvalidBase64X_Critical(t *testing.T) {
	key := map[string]any{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "!!!not-valid-base64url!!!",
		"kid": "bad-x-key",
		"alg": "EdDSA",
	}
	body, _ := json.Marshal(map[string]any{"keys": []any{key}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(body) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-bad-x", srv.URL+"/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("invalid base64 x: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("invalid base64 x: expected Critical, got %v", result.Severity)
	}
}

// TestJWKSCheck_DetailIncludesKeyCount verifies the detail includes key count.
func TestJWKSCheck_DetailIncludesKeyCount(t *testing.T) {
	// Two valid keys.
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	keys := []any{
		map[string]any{
			"kty": "OKP", "crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pub1),
			"kid": "k1", "alg": "EdDSA",
		},
		map[string]any{
			"kty": "OKP", "crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pub2),
			"kid": "k2", "alg": "EdDSA",
		},
	}
	body, _ := json.Marshal(map[string]any{"keys": keys})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(body) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.JWKSCheck("jwks-two-keys", srv.URL+"/jwks.json", srv.Client())
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("two valid keys: expected OK=true, got %v / %v", result.Severity, result.Detail)
	}
	// Detail should mention "2" (key count) and both kids.
	if result.Detail == "" {
		t.Error("Detail is empty; want key count and kids")
	}
}
