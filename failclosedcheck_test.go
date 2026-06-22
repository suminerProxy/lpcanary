package lpcanary_test

// failclosedcheck_test.go — TDD tests for FailClosedCheck (SP-8 Task 2).
//
// THE regression guard: catches edge EDGE_REQUIRE_AUTH=false class of bug.
//
// Tests:
//   - Endpoint returns 401 (no credentials) → OK (properly closed)
//   - Endpoint returns 403 (no credentials) → OK (properly closed)
//   - Endpoint returns 200 (no credentials) → Critical (FAIL-OPEN!)
//   - Endpoint returns 200 with invalid bearer → Critical (FAIL-OPEN!)
//   - Endpoint returns 401 with invalid bearer → OK (properly closed)
//   - Detail string must say "fail-open" on fail-open detection.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/suminerProxy/lpcanary"
)

// TestFailClosedCheck_Returns401_OK verifies that a 401 response to an
// unauthenticated request is treated as properly closed.
func TestFailClosedCheck_Returns401_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	chk := lpcanary.FailClosedCheck("fail-closed-401", srv.URL+"/protected", http.DefaultClient, lpcanary.FailClosedOpts{})
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("401 response: expected OK=true, got OK=false, detail=%q", result.Detail)
	}
}

// TestFailClosedCheck_Returns403_OK verifies that a 403 response to an
// unauthenticated request is treated as properly closed.
func TestFailClosedCheck_Returns403_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Forbidden", http.StatusForbidden)
	}))
	defer srv.Close()

	chk := lpcanary.FailClosedCheck("fail-closed-403", srv.URL+"/protected", http.DefaultClient, lpcanary.FailClosedOpts{})
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("403 response: expected OK=true, got OK=false, detail=%q", result.Detail)
	}
}

// TestFailClosedCheck_Returns200_Critical verifies that a 200 response to an
// unauthenticated request is FAIL-OPEN → Critical.
func TestFailClosedCheck_Returns200_Critical(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate EDGE_REQUIRE_AUTH=false: returns 200 to everyone.
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"data":"secret"}`)) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.FailClosedCheck("fail-open-200", srv.URL+"/protected", http.DefaultClient, lpcanary.FailClosedOpts{})
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("200 response to unauthenticated: expected OK=false (FAIL-OPEN)")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("200 response: expected Critical, got %v", result.Severity)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "fail-open") {
		t.Errorf("Detail should mention fail-open; got %q", result.Detail)
	}
}

// TestFailClosedCheck_InvalidBearer_Returns401_OK verifies that an invalid
// bearer token is also properly rejected (401).
func TestFailClosedCheck_InvalidBearer_Returns401_OK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always reject regardless of any token.
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()

	chk := lpcanary.FailClosedCheck("fail-closed-bad-bearer", srv.URL+"/protected",
		http.DefaultClient,
		lpcanary.FailClosedOpts{InvalidBearer: "definitely-invalid-token-xyz"})
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("invalid bearer → 401: expected OK=true, got OK=false, detail=%q", result.Detail)
	}
}

// TestFailClosedCheck_InvalidBearer_Returns200_Critical verifies that a 200
// response to an invalid bearer token is FAIL-OPEN → Critical.
func TestFailClosedCheck_InvalidBearer_Returns200_Critical(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate total auth bypass: 200 to any request including invalid tokens.
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"open":"for business"}`)) //nolint:errcheck
	}))
	defer srv.Close()

	chk := lpcanary.FailClosedCheck("fail-open-bearer", srv.URL+"/protected",
		http.DefaultClient,
		lpcanary.FailClosedOpts{InvalidBearer: "invalid-token-here"})
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("200 response to invalid bearer: expected OK=false (FAIL-OPEN)")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("200 to invalid bearer: expected Critical, got %v", result.Severity)
	}
	if !strings.Contains(strings.ToLower(result.Detail), "fail-open") {
		t.Errorf("Detail should mention fail-open; got %q", result.Detail)
	}
}

// TestFailClosedCheck_ServerUnreachable_Critical verifies that a connection
// failure (unreachable server) is treated as Critical.
func TestFailClosedCheck_ServerUnreachable_Critical(t *testing.T) {
	// Use a URL that will fail to connect.
	chk := lpcanary.FailClosedCheck("fail-closed-unreachable",
		"http://127.0.0.1:1",
		http.DefaultClient,
		lpcanary.FailClosedOpts{})
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("unreachable: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("unreachable: expected Critical, got %v", result.Severity)
	}
}
