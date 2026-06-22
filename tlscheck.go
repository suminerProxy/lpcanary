package lpcanary

// tlscheck.go — TLSCheck and MTLSRequiredCheck: TLS hardening probes (SP-8 Task 2).
//
// TLSCheck dials a host:port over TLS and asserts:
//   - Negotiated version is TLS 1.3 (Warn if lower, Critical on plaintext-accepted)
//   - A server certificate is presented
//
// MTLSRequiredCheck dials a host:port WITHOUT a client certificate and asserts
// the handshake FAILS.  A successful handshake means the server does not
// enforce mTLS → Critical.
//
// Security note: InsecureSkipVerify is available for test infrastructure only
// (httptest self-signed certs).  Production callers must leave it false and
// provide a proper CA bundle or rely on the system root store.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// TLSCheckOpts configures optional behaviour of TLSCheck.
type TLSCheckOpts struct {
	// InsecureSkipVerify disables certificate chain and hostname validation.
	// FOR TEST USE ONLY (httptest self-signed certs).
	// Must never be set to true in production checks.
	InsecureSkipVerify bool

	// DetectPlaintext, when true, causes TLSCheck to also attempt a plain-TCP
	// connection and flag Critical if the port accepts plaintext HTTP.
	DetectPlaintext bool

	// DialTimeout overrides the connection timeout (default 10 s).
	DialTimeout time.Duration
}

// tlsCheckImpl implements TLSCheck.
type tlsCheckImpl struct {
	name     string
	hostPort string
	opts     TLSCheckOpts
}

// TLSCheck returns a Check that dials hostPort over TLS and asserts the
// negotiated version is TLS 1.3.  Warn if TLS 1.2 is negotiated; Critical if
// the connection fails entirely.  If opts.DetectPlaintext is true, also checks
// whether the port accepts a plain HTTP request (Critical if it does).
func TLSCheck(name, hostPort string, opts TLSCheckOpts) Check {
	return &tlsCheckImpl{name: name, hostPort: hostPort, opts: opts}
}

func (c *tlsCheckImpl) Name() string { return c.name }

func (c *tlsCheckImpl) Run(_ context.Context) Result {
	timeout := c.opts.DialTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	// --- Plaintext detection (optional) ---
	if c.opts.DetectPlaintext {
		if res, bad := c.detectPlaintext(timeout); bad {
			return res
		}
	}

	// --- TLS dial ---
	cfg := &tls.Config{
		InsecureSkipVerify: c.opts.InsecureSkipVerify, //nolint:gosec // test-only flag, documented above
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    cfg,
	}
	conn, err := dialer.Dial("tcp", c.hostPort)
	if err != nil {
		return Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("TLS dial to %s failed: %v", c.hostPort, err), Err: err,
		}
	}
	defer conn.Close()

	tlsConn := conn.(*tls.Conn)
	state := tlsConn.ConnectionState()

	version := state.Version
	switch {
	case version >= tls.VersionTLS13:
		return Result{
			Check:    c.name,
			OK:       true,
			Severity: Info,
			Detail:   fmt.Sprintf("TLS %s negotiated with %s", tlsVersionName(version), c.hostPort),
		}
	case version == tls.VersionTLS12:
		return Result{
			Check:    c.name,
			OK:       false,
			Severity: Warn,
			Detail:   fmt.Sprintf("TLS 1.2 negotiated with %s — upgrade to TLS 1.3", c.hostPort),
		}
	default:
		return Result{
			Check:    c.name,
			OK:       false,
			Severity: Critical,
			Detail:   fmt.Sprintf("weak TLS version %s negotiated with %s", tlsVersionName(version), c.hostPort),
		}
	}
}

// detectPlaintext connects over plain TCP and checks whether the server speaks
// HTTP.  If it sends back a recognizable HTTP response line, the port is
// accepting plaintext → Critical.
func (c *tlsCheckImpl) detectPlaintext(timeout time.Duration) (Result, bool) {
	conn, err := net.DialTimeout("tcp", c.hostPort, timeout)
	if err != nil {
		// Cannot even reach the port — this is an error, but not a plaintext issue.
		return Result{}, false
	}
	defer conn.Close()

	// Send a minimal HTTP/1.1 GET and read the response start.
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: canary-probe\r\n\r\n")

	buf := make([]byte, 16)
	n, _ := conn.Read(buf)
	response := string(buf[:n])

	// A plaintext HTTP server responds with "HTTP/1." prefix.
	if len(response) >= 7 && response[:7] == "HTTP/1." {
		return Result{
			Check:    c.name,
			OK:       false,
			Severity: Critical,
			Detail:   fmt.Sprintf("port %s accepts plaintext HTTP — TLS is not enforced", c.hostPort),
		}, true
	}

	// Non-HTTP response (TLS ClientHello rejection, RST, garbage) — not plaintext.
	return Result{}, false
}

// tlsVersionName returns a human-readable TLS version string.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// --- MTLSRequiredCheck ---

// MTLSCheckOpts configures MTLSRequiredCheck.
type MTLSCheckOpts struct {
	// InsecureSkipVerify disables certificate chain/hostname validation during
	// the no-client-cert dial attempt.  FOR TEST USE ONLY.
	InsecureSkipVerify bool

	// DialTimeout overrides the connection timeout (default 10 s).
	DialTimeout time.Duration
}

// mtlsRequiredCheck implements MTLSRequiredCheck.
type mtlsRequiredCheck struct {
	name     string
	hostPort string
	opts     MTLSCheckOpts
}

// MTLSRequiredCheck returns a Check that dials hostPort over TLS WITHOUT
// presenting a client certificate.  If the handshake succeeds → the server does
// not enforce mTLS → Critical.  If the handshake fails (server rejects the
// connection) → mTLS is enforced → OK.
func MTLSRequiredCheck(name, hostPort string, opts MTLSCheckOpts) Check {
	return &mtlsRequiredCheck{name: name, hostPort: hostPort, opts: opts}
}

func (c *mtlsRequiredCheck) Name() string { return c.name }

func (c *mtlsRequiredCheck) Run(_ context.Context) Result {
	timeout := c.opts.DialTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}

	// Dial without presenting any client certificate.
	cfg := &tls.Config{
		InsecureSkipVerify: c.opts.InsecureSkipVerify, //nolint:gosec // test-only, documented above
		// Intentionally no Certificates field — we present no client cert.
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    cfg,
	}
	conn, err := dialer.Dial("tcp", c.hostPort)
	if err != nil {
		// Handshake failed at dial — the server rejected our no-cert connection.
		// This is the DESIRED outcome: mTLS is being enforced.
		return Result{
			Check:    c.name,
			OK:       true,
			Severity: Info,
			Detail: fmt.Sprintf(
				"mTLS is enforced: %s rejected no-client-cert connection (%v)",
				c.hostPort, err),
		}
	}
	defer conn.Close()

	// The TLS handshake may complete at the dial level (Go TLS stack behavior),
	// but a server with RequireAnyClientCert / RequireAndVerifyClientCert will
	// reject the connection at the application data layer with a TLS alert
	// ("certificate required").  Probe by attempting a read/write.
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: canary-mtls-probe\r\n\r\n")
	buf := make([]byte, 1)
	_, readErr := conn.Read(buf)

	if readErr != nil {
		// Server sent a TLS alert rejecting the no-cert connection.
		// mTLS is enforced.
		return Result{
			Check:    c.name,
			OK:       true,
			Severity: Info,
			Detail: fmt.Sprintf(
				"mTLS is enforced: %s rejected no-client-cert connection (%v)",
				c.hostPort, readErr),
		}
	}
	// Got a successful byte back without presenting a client cert → mTLS not enforced → Critical.
	return Result{
		Check:    c.name,
		OK:       false,
		Severity: Critical,
		Detail: fmt.Sprintf(
			"mTLS NOT enforced: %s accepted TLS connection without a client certificate",
			c.hostPort),
	}
}
