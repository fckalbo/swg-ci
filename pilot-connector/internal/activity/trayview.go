package activity

// W7 AS-7: what one session's tray may be told over the pipe (the health block). Only that
// session: the record's state as this session sees it, whether it records now, and its notice.
// Never another session's state, SID or name, so a person on a shared PC does not learn whether
// someone else on it is recorded.

// Tray view states.
const (
	TrayOff     = "off"     // the record is off
	TrayArmed   = "armed"   // on for this PC, not for the person in this session
	TrayOn      = "on"      // on for the person in this session
	TrayExpired = "expired" // no authenticated answer for DefaultAuthExpiry: nothing new is recorded
)

// TrayView is one session's view of the record.
type TrayView struct {
	State         string
	Collecting    bool    // this session records now: notice acked and its tray running
	Notice        *Notice // the current notice, only while State is TrayOn
	RetentionDays int     // with Notice: the "Kept: {N} days" of the notice
	NoticePending bool    // Notice still waits for this session's ack (PendingNotice)
}

// TrayView returns what the tray of sessionID may be told. A session the last tick did not see
// with a listed person (unlisted, session 0, unknown) reads armed while the record is on.
func (s *Sensor) TrayView(sessionID int) TrayView {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.policy.On:
		return TrayView{State: TrayOff}
	case s.expired:
		return TrayView{State: TrayExpired}
	}
	cur := s.sessions[sessionID]
	if sessionID <= 0 || cur == nil {
		return TrayView{State: TrayArmed}
	}
	n := s.policy.Notice
	pending := cur.acked != n.Version
	return TrayView{
		State:         TrayOn,
		Collecting:    !pending && s.trayAlive(sessionID),
		Notice:        &n,
		RetentionDays: s.policy.RetentionDays,
		NoticePending: pending,
	}
}
