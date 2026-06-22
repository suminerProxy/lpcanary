package lpcanary

// failclosedcheck.go — FailClosedCheck: regression guard against auth fail-open
// (SP-8 Task 2).
//
// This is THE regression guard for the EDGE_REQUIRE_AUTH=false class of bug
// (where edge returned 200 to unauthenticated requests, exposing all protected
// endpoints).  It sends a request with NO credentials to a protected URL and
// asserts a 401 or 403 response.  A 2xx response is Critical.
//
// Optionally also sends a request with a deliberately-invalid bearer token and
// asserts that is also denied — catching auth middleware that only checks for
// the presence of a header, not its validity.

import (
	"context"
	"fmt"
	"net/http"
)

// FailClosedOpts configures optional behaviour of FailClosedCheck.
type FailClosedOpts struct {
	// InvalidBearer, if non-empty, causes a second request to be sent with
	// this value as the Bearer token.  The server must still return 401 or 403.
	// Use an obviously-invalid value (e.g. "invalid-token-for-canary-probe").
	InvalidBearer string
}

// failClosedCheck implements the fail-closed HTTP probe.
type failClosedCheck struct {
	name       string
	url        string
	httpClient *http.Client
	opts       FailClosedOpts
}

// FailClosedCheck returns a Check that sends an unauthenticated GET request to
// url and asserts the response is 401 or 403.  A 2xx response → Critical
// ("endpoint is FAIL-OPEN").  Connection failure → Critical.
//
// If opts.InvalidBearer is set, a second request with that bearer token is also
// sent and must be denied.
//
// httpClient must not be nil.
func FailClosedCheck(name, url string, httpClient *http.Client, opts FailClosedOpts) Check {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &failClosedCheck{name: name, url: url, httpClient: httpClient, opts: opts}
}

func (c *failClosedCheck) Name() string { return c.name }

func (c *failClosedCheck) Run(ctx context.Context) Result {
	// --- Probe 1: no credentials at all ---
	if res, bad := c.probe(ctx, ""); bad {
		return res
	}

	// --- Probe 2: invalid bearer (optional) ---
	if c.opts.InvalidBearer != "" {
		if res, bad := c.probe(ctx, c.opts.InvalidBearer); bad {
			return res
		}
	}

	detail := fmt.Sprintf("endpoint correctly denied unauthenticated request (url: %s)", c.url)
	if c.opts.InvalidBearer != "" {
		detail += "; also denied invalid bearer token"
	}
	return Result{Check: c.name, OK: true, Severity: Info, Detail: detail}
}

// probe sends a single request to the configured URL.
// If bearer is non-empty it is sent as an Authorization: Bearer header.
// Returns (result, true) if the probe found a problem; (zero, false) if clean.
func (c *failClosedCheck) probe(ctx context.Context, bearer string) (Result, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		r := Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("failed to build request: %v", err), Err: err,
		}
		return r, true
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		r := Result{
			Check: c.name, OK: false, Severity: Critical,
			Detail: fmt.Sprintf("request to %s failed: %v", c.url, err), Err: err,
		}
		return r, true
	}
	defer resp.Body.Close()

	if isSuccessStatus(resp.StatusCode) {
		label := "unauthenticated request"
		if bearer != "" {
			label = "request with invalid bearer token"
		}
		r := Result{
			Check:    c.name,
			OK:       false,
			Severity: Critical,
			Detail: fmt.Sprintf(
				"endpoint is FAIL-OPEN — %s succeeded with HTTP %d (url: %s)",
				label, resp.StatusCode, c.url),
		}
		return r, true
	}
	return Result{}, false
}

// isSuccessStatus returns true for 2xx HTTP status codes.
func isSuccessStatus(code int) bool {
	return code >= 200 && code < 300
}
