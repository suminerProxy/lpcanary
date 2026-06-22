// Package lpcanary implements a security 巡检 (inspection) framework for the
// unified-auth infrastructure (SP-8). It provides a composable check interface,
// a runner that collects results into a report, and renderers (text/JSON) whose
// exit-code semantics drive cron and hermes alerting.
package lpcanary

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Severity classifies how serious a check failure is.
type Severity int

const (
	// Info is for informational results that do not indicate a problem.
	Info Severity = iota
	// Warn indicates a degraded-but-not-broken posture (e.g. cert expiring soon).
	Warn
	// Critical indicates an active security posture violation.
	Critical
)

// String returns the human-readable name of the severity level.
func (s Severity) String() string {
	switch s {
	case Warn:
		return "Warn"
	case Critical:
		return "Critical"
	default:
		return "Info"
	}
}

// Result is the output of a single check run.
type Result struct {
	Check    string    // check name
	OK       bool      // true = posture is healthy
	Severity Severity  // only meaningful when OK==false
	Detail   string    // human-readable explanation
	Err      error     // underlying error, if any
	RunAt    time.Time // when the check ran
}

// Check is the interface every inspector implements.
type Check interface {
	Name() string
	Run(ctx context.Context) Result
}

// Runner holds a set of checks and executes them sequentially.
type Runner struct {
	checks []Check
}

// Add appends a check to the runner.
func (r *Runner) Add(c Check) {
	r.checks = append(r.checks, c)
}

// Run executes all checks and returns an aggregated Report.
func (r *Runner) Run(ctx context.Context) Report {
	results := make([]Result, 0, len(r.checks))
	for _, c := range r.checks {
		res := c.Run(ctx)
		res.RunAt = time.Now()
		if res.Check == "" {
			res.Check = c.Name()
		}
		results = append(results, res)
	}
	return Report{Results: results}
}

// Report aggregates all check results from a single runner invocation.
type Report struct {
	Results []Result
}

// Failed returns every result whose OK field is false.
func (rp *Report) Failed() []Result {
	var out []Result
	for _, r := range rp.Results {
		if !r.OK {
			out = append(out, r)
		}
	}
	return out
}

// MaxSeverity returns the highest severity among all results.
func (rp *Report) MaxSeverity() Severity {
	max := Info
	for _, r := range rp.Results {
		if r.Severity > max {
			max = r.Severity
		}
	}
	return max
}

// ExitCode returns 0 if all checks passed, or 1 if any check failed (OK==false).
// This allows the binary to be used directly in cron/hermes health gates.
func (rp *Report) ExitCode() int {
	if len(rp.Failed()) > 0 {
		return 1
	}
	return 0
}

// jsonResult is the JSON-serialisable form of Result.
type jsonResult struct {
	Check    string `json:"check"`
	OK       bool   `json:"ok"`
	Severity string `json:"severity"`
	Detail   string `json:"detail,omitempty"`
	ErrMsg   string `json:"error,omitempty"`
	RunAt    string `json:"run_at"`
}

// JSON renders the report as a JSON string.
func (rp *Report) JSON() string {
	rows := make([]jsonResult, len(rp.Results))
	for i, r := range rp.Results {
		jr := jsonResult{
			Check:    r.Check,
			OK:       r.OK,
			Severity: r.Severity.String(),
			Detail:   r.Detail,
			RunAt:    r.RunAt.UTC().Format(time.RFC3339),
		}
		if r.Err != nil {
			jr.ErrMsg = r.Err.Error()
		}
		rows[i] = jr
	}
	payload := struct {
		Results     []jsonResult `json:"results"`
		ExitCode    int          `json:"exit_code"`
		MaxSeverity string       `json:"max_severity"`
	}{
		Results:     rows,
		ExitCode:    rp.ExitCode(),
		MaxSeverity: rp.MaxSeverity().String(),
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Sprintf(`{"error":%q}`, err.Error())
	}
	return string(b)
}

// Text renders the report as a human-readable multi-line string.
func (rp *Report) Text() string {
	var sb strings.Builder
	for _, r := range rp.Results {
		status := "OK"
		if !r.OK {
			status = "FAIL"
		}
		line := fmt.Sprintf("[%s] %-12s %s", status, r.Severity.String(), r.Check)
		if r.Detail != "" {
			line += " — " + r.Detail
		}
		if r.Err != nil {
			line += fmt.Sprintf(" (err: %v)", r.Err)
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	sb.WriteString(fmt.Sprintf("\n%d checks, %d failed, max severity: %s\n",
		len(rp.Results), len(rp.Failed()), rp.MaxSeverity()))
	return sb.String()
}
