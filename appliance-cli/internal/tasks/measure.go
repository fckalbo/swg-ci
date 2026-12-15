package tasks

// ProgressPct returns floor(done*100/total), capped at 99 unless state is done.
// Nil when total is missing.
func ProgressPct(m Measure, state State) *int {
	if m.Total == nil {
		return nil
	}
	total := *m.Total
	if total <= 0 {
		return nil
	}
	pct := int((m.Done * 100.0) / total)
	if pct > 100 {
		pct = 100
	}
	if state != StateDone && pct >= 100 {
		pct = 99
	}
	return &pct
}
