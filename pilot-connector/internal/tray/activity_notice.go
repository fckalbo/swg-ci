package tray

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"

// W7 AS-7: the activity record in the tray. Everything comes from the service's health answer
// over the pipe (the block for this tray's own session); the tray reads no registry and no file.
//
// The notice opens by itself at every sign-in (the tray starts at sign-in, and opens it on the
// first answer that has a notice for this person) and again whenever its version changes. The
// menu line shows only while the record is on for this person: never when it is off, armed with
// this person unlisted, or expired.

// activityLine is what the tray shows for one health answer.
type activityLine struct {
	Show     bool   // the menu lines are shown
	Title    string // "Activity record: on" (click: the notice)
	Hint     string // the menu line's tooltip
	When     string // the ruled menu line under it: recorded only while this icon runs
	AutoOpen bool   // open the notice now
}

// noticeTracker remembers, for one run of the tray, the notice version it opened by itself and
// whether the service then had it acknowledged.
type noticeTracker struct {
	opened  int
	settled bool // the service said this version needs no ack in this session
}

func noticeOf(h *ipc.ActivityHealth) (ipc.ActivityNotice, bool) {
	if h == nil || h.PCState != "on" || h.Notice == nil || h.Notice.Version <= 0 {
		return ipc.ActivityNotice{}, false
	}
	return *h.Notice, true
}

func (t *noticeTracker) next(h *ipc.ActivityHealth) activityLine {
	n, ok := noticeOf(h)
	if !ok {
		return activityLine{}
	}
	w, _ := trayWords(n.Lang)
	l := activityLine{Show: true, Title: w["tray.activity.menu"], Hint: w["tray.activity.menuHint"], When: w["tray.activity.menuLine"]}
	switch {
	case n.Version != t.opened:
		t.opened = n.Version
		l.AutoOpen = true
	case h.NoticePending && t.settled:
		// The service asks again for a version it had taken (it restarted and lost the ack):
		// nothing is recorded until the notice is shown again.
		l.AutoOpen = true
	}
	t.settled = !h.NoticePending
	return l
}

// ackFor says what the notice's button does for the page of notice version: send the ack (the
// service says this session still waits for that version), only close (already acknowledged in
// this session), or stale (the page shows a notice the service no longer has: show it again).
func ackFor(h *ipc.ActivityHealth, version int) (send, stale bool) {
	n, ok := noticeOf(h)
	if !ok || n.Version != version {
		return false, true
	}
	return h.NoticePending, false
}
