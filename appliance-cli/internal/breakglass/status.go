package breakglass

import (
	"fmt"
	"strings"
	"time"
)

// StatusReport is a human-readable status summary.
type StatusReport struct {
	Active      bool     `json:"active"`
	Summary     string   `json:"summary,omitempty"`
	CaseID      string   `json:"case_id,omitempty"`
	NotBefore   string   `json:"not_before,omitempty"`
	NotAfter    string   `json:"not_after,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	RecentAudit []string `json:"recent_audit,omitempty"`
}

// BuildStatus returns current breakglass status at now.
func BuildStatus(now time.Time) (*StatusReport, error) {
	_ = AuditSSHLoginsFromJournal()
	_ = ExpireCheck(now)

	st, err := LoadActiveState()
	if err != nil {
		return nil, err
	}
	lines, err := ReadRecentAuditLines(20)
	if err != nil {
		return nil, err
	}
	rep := &StatusReport{
		RecentAudit: lines,
		Summary:     "inactive",
	}
	if st != nil && WindowActive(st, now) {
		rep.Active = true
		rep.Summary = formatActiveSummary(st)
		rep.CaseID = st.Bundle.CaseID
		rep.NotBefore = st.Bundle.NotBefore
		rep.NotAfter = st.Bundle.NotAfter
	} else if st != nil {
		rep.Summary = "installed bundle not in active window"
	}
	rep.Warnings = SSHDListenWarnings()
	return rep, nil
}

// ReadStatus is BuildStatus without side effects: it does not run the expiry
// check (which masks ssh and reloads systemd even when nothing is open) nor scan
// the journal. The host agent calls it on every Admin UI page view; closing an
// expired window stays the job of the boot unit and the expiry timer.
func ReadStatus(now time.Time) (*StatusReport, error) {
	st, err := LoadActiveState()
	if err != nil {
		return nil, err
	}
	lines, err := ReadRecentAuditLines(20)
	if err != nil {
		return nil, err
	}
	rep := &StatusReport{RecentAudit: lines, Summary: "inactive"}
	if st != nil && WindowActive(st, now) {
		rep.Active = true
		rep.Summary = formatActiveSummary(st)
		rep.CaseID = st.Bundle.CaseID
		rep.NotBefore = st.Bundle.NotBefore
		rep.NotAfter = st.Bundle.NotAfter
	}
	return rep, nil
}

// FormatStatusText renders status for CLI.
func FormatStatusText(rep *StatusReport) string {
	var b strings.Builder
	if rep.Active {
		fmt.Fprintf(&b, "active: %s\n", rep.Summary)
	} else {
		fmt.Fprintf(&b, "inactive\n")
		if rep.Summary != "" && rep.Summary != "inactive" {
			fmt.Fprintf(&b, "note: %s\n", rep.Summary)
		}
	}
	if len(rep.Warnings) > 0 {
		b.WriteString("warnings:\n")
		for _, w := range rep.Warnings {
			fmt.Fprintf(&b, "  ⚠ %s\n", w)
		}
	}
	if len(rep.RecentAudit) > 0 {
		b.WriteString("recent audit:\n")
		for _, ln := range rep.RecentAudit {
			fmt.Fprintf(&b, "  %s\n", ln)
		}
	}
	return b.String()
}
