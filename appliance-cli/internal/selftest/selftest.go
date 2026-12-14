// Package selftest implements `amastan selftest` (doc 24 §7): box-level checks on the host plus the
// in-app probe run inside the sidecar (python -m app.selftest.probe --json), merged into one report.
// Read-only. A check that cannot run reports "skip" with the reason — never a pass it did not prove.
package selftest

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	Pass = "pass"
	Warn = "warn"
	Fail = "fail"
	Skip = "skip"
)

// Check is one self-test result; the JSON shape matches the sidecar probe.
type Check struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Fix     string `json:"fix,omitempty"`
	AmsCode string `json:"ams_code,omitempty"`
}

// Report is what `amastan selftest --json` prints and what is stored as last.json.
type Report struct {
	Version    int            `json:"version"`
	StartedAt  time.Time      `json:"started_at"`
	DurationMs int64          `json:"duration_ms"`
	Layout     string         `json:"layout"`
	Summary    map[string]int `json:"summary"`
	Checks     []Check        `json:"checks"`
}

// Summarize counts statuses and sorts checks by ID.
func Summarize(checks []Check) map[string]int {
	out := map[string]int{Pass: 0, Warn: 0, Fail: 0, Skip: 0}
	for _, c := range checks {
		out[c.Status]++
	}
	sort.SliceStable(checks, func(i, j int) bool { return checks[i].ID < checks[j].ID })
	return out
}

// SummaryLine is the one-line verdict shown under the table, e.g. "17 PASS · 1 WARN · 0 FAIL".
func SummaryLine(s map[string]int) string {
	line := fmt.Sprintf("%d PASS · %d WARN · %d FAIL", s[Pass], s[Warn], s[Fail])
	if s[Skip] > 0 {
		line += fmt.Sprintf(" · %d SKIP", s[Skip])
	}
	return line
}

// Table renders the human report (no colour; the console UI in Phase D adds the theme).
func Table(r Report) string {
	var b strings.Builder
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "%-4s  %-6s %s", strings.ToUpper(c.Status), c.ID, c.Title)
		if c.Detail != "" {
			fmt.Fprintf(&b, " — %s", c.Detail)
		}
		b.WriteString("\n")
		if c.Fix != "" && (c.Status == Fail || c.Status == Warn) {
			fmt.Fprintf(&b, "              fix: %s\n", c.Fix)
		}
	}
	fmt.Fprintf(&b, "\n%s  (%d ms, layout %s)\n", SummaryLine(r.Summary), r.DurationMs, r.Layout)
	return b.String()
}
