package lpcanary_test

// tlscheck_test.go — TDD tests for TLSCheck and MTLSRequiredCheck (SP-8 Task 2).
//
// Tests:
//   TLSCheck:
//     - httptest TLS server → version detected, check passes for TLS 1.2 (Warn)
//       and TLS 1.3 (OK) — we assert the version detection works.
//     - Non-TLS TCP port that returns HTTP → plaintext-accepted → Critical.
//
//   MTLSRequiredCheck:
//     - Server with RequireAndVerifyClientCert → no-client-cert dial → handshake
//       fails → OK (mTLS enforced).
//     - Server with NoClientCert → no-client-cert dial succeeds → Critical
//       (mTLS not enforced).

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/suminerProxy/lpcanary"
)

// --- TLSCheck ---

// TestTLSCheck_TLS12Server_Warn verifies that a TLS 1.2 server triggers Warn
// (negotiated version < 1.3).
func TestTLSCheck_TLS12Server_Warn(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	// Force TLS 1.2 max version so the negotiated version is TLS 1.2.
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	host := hostPortFromURL(t, srv.URL)
	chk := lpcanary.TLSCheck("tls-1.2-server", host, lpcanary.TLSCheckOpts{
		InsecureSkipVerify: true, // httptest uses a self-signed cert
	})
	result := chk.Run(context.Background())

	// TLS 1.2 should trigger a Warn (not Critical, not OK at Info).
	if result.OK {
		t.Errorf("TLS 1.2: expected OK=false (Warn), got OK=true, detail=%q", result.Detail)
	}
	if result.Severity != lpcanary.Warn {
		t.Errorf("TLS 1.2: expected Warn severity, got %v (detail=%q)", result.Severity, result.Detail)
	}
}

// TestTLSCheck_TLS13Server_OK verifies that a TLS 1.3 server passes.
func TestTLSCheck_TLS13Server_OK(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()

	host := hostPortFromURL(t, srv.URL)
	chk := lpcanary.TLSCheck("tls-1.3-server", host, lpcanary.TLSCheckOpts{
		InsecureSkipVerify: true,
	})
	result := chk.Run(context.Background())

	if !result.OK {
		t.Errorf("TLS 1.3: expected OK=true, got OK=false, severity=%v, detail=%q", result.Severity, result.Detail)
	}
}

// TestTLSCheck_PlaintextPort_Critical verifies that a plain HTTP server on a
// port that should be TLS (plaintext accepted) triggers Critical.
func TestTLSCheck_PlaintextPort_Critical(t *testing.T) {
	// Plain HTTP server — no TLS at all.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host := hostPortFromURL(t, srv.URL)
	chk := lpcanary.TLSCheck("tls-plaintext", host, lpcanary.TLSCheckOpts{
		DetectPlaintext: true,
	})
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("plaintext port: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("plaintext port: expected Critical, got %v (detail=%q)", result.Severity, result.Detail)
	}
}

// TestTLSCheck_UnreachableHost_Critical verifies that an unreachable host
// triggers Critical.
func TestTLSCheck_UnreachableHost_Critical(t *testing.T) {
	chk := lpcanary.TLSCheck("tls-unreachable", "127.0.0.1:1", lpcanary.TLSCheckOpts{})
	result := chk.Run(context.Background())

	if result.OK {
		t.Error("unreachable host: expected OK=false")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("unreachable host: expected Critical, got %v", result.Severity)
	}
}

// --- MTLSRequiredCheck ---

// TestMTLSRequiredCheck_EnforcedMTLS_OK verifies that a server requiring
// client certs is properly detected as enforcing mTLS.
func TestMTLSRequiredCheck_EnforcedMTLS_OK(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAnyClientCert, // require a client cert
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	host := hostPortFromURL(t, srv.URL)
	chk := lpcanary.MTLSRequiredCheck("mtls-enforced", host, lpcanary.MTLSCheckOpts{
		InsecureSkipVerify: true,
	})
	result := chk.Run(context.Background())

	// Server rejects no-client-cert → mTLS is enforced → OK.
	if !result.OK {
		t.Errorf("mTLS enforced: expected OK=true (handshake should fail = mTLS working), got OK=false, detail=%q", result.Detail)
	}
}

// TestMTLSRequiredCheck_NoClientCertRequired_Critical verifies that a server
// that does NOT require client certs triggers Critical (mTLS not enforced).
func TestMTLSRequiredCheck_NoClientCertRequired_Critical(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		ClientAuth: tls.NoClientCert, // no mTLS
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	host := hostPortFromURL(t, srv.URL)
	chk := lpcanary.MTLSRequiredCheck("mtls-not-enforced", host, lpcanary.MTLSCheckOpts{
		InsecureSkipVerify: true,
	})
	result := chk.Run(context.Background())

	// Server accepts no-client-cert → mTLS not enforced → Critical.
	if result.OK {
		t.Error("mTLS not enforced: expected OK=false (dial succeeded without client cert)")
	}
	if result.Severity != lpcanary.Critical {
		t.Errorf("mTLS not enforced: expected Critical, got %v (detail=%q)", result.Severity, result.Detail)
	}
}

// --- Runner integration test ---

// TestRunnerIntegration_FailOpenInMix verifies that a Report containing a
// fail-open Critical check has ExitCode != 0 and MaxSeverity = Critical.
func TestRunnerIntegration_FailOpenInMix(t *testing.T) {
	// OK: properly closed endpoint (returns 401).
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}))
	defer closedSrv.Close()

	// FAIL-OPEN: returns 200 to everyone.
	openSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer openSrv.Close()

	runner := &lpcanary.Runner{}
	runner.Add(lpcanary.FailClosedCheck("closed-ok", closedSrv.URL+"/protected",
		http.DefaultClient, lpcanary.FailClosedOpts{}))
	runner.Add(lpcanary.FailClosedCheck("open-critical", openSrv.URL+"/protected",
		http.DefaultClient, lpcanary.FailClosedOpts{}))

	report := runner.Run(context.Background())

	if report.ExitCode() == 0 {
		t.Error("Report with fail-open Critical: expected ExitCode != 0")
	}
	if report.MaxSeverity() != lpcanary.Critical {
		t.Errorf("Report with fail-open: expected MaxSeverity=Critical, got %v", report.MaxSeverity())
	}
	failed := report.Failed()
	if len(failed) != 1 {
		t.Errorf("Expected 1 failed check, got %d", len(failed))
	}
	if len(failed) > 0 && failed[0].Check != "open-critical" {
		t.Errorf("Failed check name: got %q, want %q", failed[0].Check, "open-critical")
	}
}

// hostPortFromURL extracts host:port from an httptest server URL.
func hostPortFromURL(t *testing.T, rawURL string) string {
	t.Helper()
	// rawURL looks like "https://127.0.0.1:PORT" or "http://127.0.0.1:PORT"
	for _, prefix := range []string{"https://", "http://"} {
		if len(rawURL) > len(prefix) && rawURL[:len(prefix)] == prefix {
			return rawURL[len(prefix):]
		}
	}
	// Fall back to trying to parse host manually.
	l, err := net.Listen("tcp", "")
	if err != nil {
		t.Fatalf("hostPortFromURL: %v", err)
	}
	l.Close()
	return fmt.Sprintf("127.0.0.1:%d", l.Addr().(*net.TCPAddr).Port)
}
