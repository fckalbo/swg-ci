package tasks

import (
	"fmt"
	"strings"
	"time"
)

func mustParseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func formatElapsed(started time.Time, now time.Time) string {
	if started.IsZero() {
		return "00:00"
	}
	sec := int(now.Sub(started).Seconds())
	if sec < 0 {
		sec = 0
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}

func measureText(m *Measure, state State, lang string) string {
	if m == nil {
		if lang == "fr" {
			return "En cours · progression non mesurée"
		}
		return "Working · progress not measured"
	}
	if m.Total == nil {
		return fmt.Sprintf("%.0f %s so far", m.Done, m.Unit)
	}
	pct := ProgressPct(*m, state)
	if pct == nil {
		return fmt.Sprintf("%.0f of %.0f %s", m.Done, *m.Total, m.Unit)
	}
	return fmt.Sprintf("%.0f of %.0f %s (%d%%)", m.Done, *m.Total, m.Unit, *pct)
}

func stepLabel(rec Record) (string, int, int) {
	n, m := 1, len(rec.Steps)
	if m == 0 {
		m = 1
	}
	name := ""
	for i, st := range rec.Steps {
		if st.State == "current" {
			n = i + 1
			if st.NameKey != "" {
				name = st.NameKey
			} else if st.Name != nil {
				name = st.Name.Key
			}
			break
		}
	}
	if name == "" && len(rec.Steps) > 0 {
		if rec.Steps[0].NameKey != "" {
			name = rec.Steps[0].NameKey
		} else if rec.Steps[0].Name != nil {
			name = rec.Steps[0].Name.Key
		}
	}
	if name == "" {
		name = rec.Kind
	}
	if len(name) > 28 {
		name = name[:27] + "…"
	}
	return name, n, m
}

// RenderLine is the TTY line form (§3.2).
func RenderLine(rec Record, lang string, final bool) string {
	name, n, m := stepLabel(rec)
	now := time.Now().UTC()
	if rec.EndedAt != nil {
		now = *rec.EndedAt
	}
	elapsed := formatElapsed(rec.StartedAt, now)
	prefix := fmt.Sprintf("[%d/%d]", n, m)
	meas := measureText(rec.Measure, rec.State, lang)
	if final || rec.State == StateDone {
		return fmt.Sprintf("%s %s  done  %s  took %s", prefix, name, strings.TrimSpace(meas), elapsed)
	}
	parts := []string{prefix, name}
	if meas != "" {
		parts = append(parts, meas)
	}
	parts = append(parts, "elapsed "+elapsed)
	return strings.Join(parts, "  ")
}

// RenderJournal is the non-TTY journal form.
func RenderJournal(rec Record, lang string) string {
	tag := map[State]string{
		StateRunning:   "RUNNING  ",
		StateWaiting:   "WAITING  ",
		StateDone:      "DONE     ",
		StateFailed:    "FAILED   ",
		StateCancelled: "CANCELLED",
	}[rec.State]
	if lang == "fr" {
		tag = map[State]string{
			StateRunning:   "EN COURS ",
			StateWaiting:   "ATTENTE  ",
			StateDone:      "TERMINÉ  ",
			StateFailed:    "ÉCHEC    ",
			StateCancelled: "ANNULÉ   ",
		}[rec.State]
	}
	line := RenderLine(rec, lang, rec.State == StateDone || rec.State == StateFailed || rec.State == StateCancelled)
	return tag + " " + line
}
