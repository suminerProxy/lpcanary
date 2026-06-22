package lpcanary_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/suminerProxy/lpcanary"
)

// --- Severity String() ---

func TestSeverityString(t *testing.T) {
	cases := []struct {
		sev  lpcanary.Severity
		want string
	}{
		{lpcanary.Info, "Info"},
		{lpcanary.Warn, "Warn"},
		{lpcanary.Critical, "Critical"},
	}
	for _, c := range cases {
		if got := c.sev.String(); got != c.want {
			t.Errorf("Severity(%d).String() = %q, want %q", c.sev, got, c.want)
		}
	}
}

// --- Runner collects results ---

type stubCheck struct {
	name   string
	result lpcanary.Result
}

func (s stubCheck) Name() string                             { return s.name }
func (s stubCheck) Run(_ context.Context) lpcanary.Result   { return s.result }

func TestRunnerCollectsResults(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"ok-check", lpcanary.Result{Check: "ok-check", OK: true, Severity: lpcanary.Info}})
	r.Add(stubCheck{"fail-check", lpcanary.Result{Check: "fail-check", OK: false, Severity: lpcanary.Critical, Detail: "oops"}})

	report := r.Run(context.Background())

	if len(report.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(report.Results))
	}
}

// --- Report.Failed() ---

func TestReportFailed(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"pass", lpcanary.Result{Check: "pass", OK: true, Severity: lpcanary.Info}})
	r.Add(stubCheck{"fail", lpcanary.Result{Check: "fail", OK: false, Severity: lpcanary.Warn}})

	report := r.Run(context.Background())
	failed := report.Failed()

	if len(failed) != 1 {
		t.Fatalf("Failed() returned %d items, want 1", len(failed))
	}
	if failed[0].Check != "fail" {
		t.Errorf("Failed()[0].Check = %q, want %q", failed[0].Check, "fail")
	}
}

// --- Report.MaxSeverity() ---

func TestReportMaxSeverityAllOK(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"a", lpcanary.Result{Check: "a", OK: true, Severity: lpcanary.Info}})
	report := r.Run(context.Background())
	if got := report.MaxSeverity(); got != lpcanary.Info {
		t.Errorf("MaxSeverity() = %v, want Info", got)
	}
}

func TestReportMaxSeverityCriticalWins(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"a", lpcanary.Result{Check: "a", OK: false, Severity: lpcanary.Warn}})
	r.Add(stubCheck{"b", lpcanary.Result{Check: "b", OK: false, Severity: lpcanary.Critical}})
	r.Add(stubCheck{"c", lpcanary.Result{Check: "c", OK: true, Severity: lpcanary.Info}})
	report := r.Run(context.Background())
	if got := report.MaxSeverity(); got != lpcanary.Critical {
		t.Errorf("MaxSeverity() = %v, want Critical", got)
	}
}

// --- Report.ExitCode() ---

func TestReportExitCodeZeroAllPassed(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"ok", lpcanary.Result{Check: "ok", OK: true, Severity: lpcanary.Info}})
	report := r.Run(context.Background())
	if code := report.ExitCode(); code != 0 {
		t.Errorf("ExitCode() = %d, want 0", code)
	}
}

func TestReportExitCodeNonZeroOnFailure(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"fail", lpcanary.Result{Check: "fail", OK: false, Severity: lpcanary.Critical}})
	report := r.Run(context.Background())
	if code := report.ExitCode(); code == 0 {
		t.Error("ExitCode() = 0, want non-zero when there are failures")
	}
}

func TestReportExitCodeNonZeroOnWarn(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"warn", lpcanary.Result{Check: "warn", OK: false, Severity: lpcanary.Warn}})
	report := r.Run(context.Background())
	if code := report.ExitCode(); code == 0 {
		t.Error("ExitCode() = 0, want non-zero on Warn failure")
	}
}

// --- Report.JSON() ---

func TestReportJSONRenders(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"check-a", lpcanary.Result{Check: "check-a", OK: true, Severity: lpcanary.Info, Detail: "all good"}})
	report := r.Run(context.Background())

	out := report.JSON()
	if !json.Valid([]byte(out)) {
		t.Errorf("JSON() output is not valid JSON: %s", out)
	}
	if !strings.Contains(out, "check-a") {
		t.Errorf("JSON() output missing check name: %s", out)
	}
}

// --- Report.Text() ---

func TestReportTextRenders(t *testing.T) {
	r := &lpcanary.Runner{}
	r.Add(stubCheck{"my-check", lpcanary.Result{Check: "my-check", OK: false, Severity: lpcanary.Critical, Detail: "cert expired"}})
	report := r.Run(context.Background())

	out := report.Text()
	if !strings.Contains(out, "my-check") {
		t.Errorf("Text() output missing check name: %s", out)
	}
	if !strings.Contains(out, "Critical") {
		t.Errorf("Text() output missing severity: %s", out)
	}
}
