package activity

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// CTO RULING W7 AS-4 §6.5 (W-4): collection runs only while that session's tray is running and has
// acked the current notice. Closing the tray stops new rows there, and the heartbeat says so per
// person (state tray_closed). The tray-alive signal is the pipe connection (AS-7).

func userState(rep domain.ActivityReport, sessionID int) string {
	for _, u := range rep.SessionUsers {
		if u.SessionID == sessionID {
			return u.State
		}
	}
	return ""
}

func TestClosingTheTrayStopsNewRows(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\before.exe`))
	g.trays.closed[2] = true
	g.s.Ingest(Raw{Kind: KindProgramStart, At: g.clock.Now(), SessionID: 2, UserSID: sidOne,
		Program: &domain.ActivityProgram{Name: "between.exe", Path: `C:\between.exe`}}) // before the next tick
	rep := g.apply(policyJSON([]string{sidOne}, nil, 1))
	if userState(rep, 2) != UserTrayClosed || rep.State == domain.ActivityCollecting || g.src.Running() {
		t.Fatalf("state %q user %q running=%v", rep.State, userState(rep, 2), g.src.Running())
	}
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 || got[0].Program.Name != "before.exe" {
		t.Fatalf("rows %+v: only the row from before the tray closed", got)
	}
	// The tray comes back in the same session: the ack stands (same notice), recording resumes.
	delete(g.trays.closed, 2)
	rep = g.apply(policyJSON([]string{sidOne}, nil, 1))
	if rep.State != domain.ActivityCollecting || userState(rep, 2) != UserCollecting || !g.src.Running() {
		t.Fatalf("state %q user %q after the tray came back", rep.State, userState(rep, 2))
	}
}

// Without the tray the notice cannot be shown: no pre-notice buffer, no source, and no ack.
func TestNoTrayNoNoticeNoBuffer(t *testing.T) {
	g := newRig(t)
	g.trays.closed[2] = true
	rep := g.apply(policyJSON([]string{sidOne}, nil, 1))
	if userState(rep, 2) != UserTrayClosed || g.src.Running() {
		t.Fatalf("user %q running=%v", userState(rep, 2), g.src.Running())
	}
	g.s.Ingest(prog(`%PROGRAMFILES%\Example\a.exe`))
	if g.s.buffered(2) != 0 {
		t.Fatal("buffered without a tray")
	}
	if g.s.AckNotice(2, 1) {
		t.Fatal("an ack was taken with the tray closed")
	}
	g.nothingRuns(rep, rep.State)
}

// Two sessions, one tray closed: only the other session records.
func TestOneTrayClosedOfTwo(t *testing.T) {
	g := newRig(t)
	g.sess.list = []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}, {SID: sidTwo, Account: acctTwo, SessionID: 3}}
	pol := policyJSON([]string{sidOne, sidTwo}, nil, 1)
	g.apply(pol)
	g.s.AckNotice(2, 1)
	g.s.AckNotice(3, 1)
	g.trays.closed[3] = true
	rep := g.apply(pol)
	if userState(rep, 2) != UserCollecting || userState(rep, 3) != UserTrayClosed {
		t.Fatalf("users %+v", rep.SessionUsers)
	}
	g.emit(prog(`%PROGRAMFILES%\Example\one.exe`))
	two := prog(`%PROGRAMFILES%\Example\two.exe`)
	two.SessionID, two.UserSID, two.UserAccount = 3, sidTwo, acctTwo
	g.emit(two)
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 || got[0].SessionID != 2 {
		t.Fatalf("rows %+v", got)
	}
}

// Each listed person's state reaches the heartbeat: not_listed, notice_pending, collecting.
func TestPerPersonStates(t *testing.T) {
	g := newRig(t)
	g.sess.list = []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}, {SID: sidTwo, Account: acctTwo, SessionID: 3}}
	rep := g.apply(policyJSON([]string{sidOne}, nil, 1))
	if userState(rep, 2) != UserNoticePending || userState(rep, 3) != UserNotListed {
		t.Fatalf("users %+v", rep.SessionUsers)
	}
	g.s.AckNotice(2, 1)
	rep = g.apply(policyJSON([]string{sidOne}, nil, 1))
	if userState(rep, 2) != UserCollecting {
		t.Fatalf("users %+v", rep.SessionUsers)
	}
}

// No tray signal wired at all (the AS-4 app, before AS-7): nothing is ever collected.
func TestNoTraySignalNothingCollects(t *testing.T) {
	g := newRig(t)
	g.s = New(Config{Dir: g.dir, Key: g.s.cfg.Key, Now: g.clock.Now, Sources: []Source{g.src}, Sessions: g.sess})
	rep := g.apply(policyJSON([]string{sidOne}, nil, 1))
	if g.s.AckNotice(2, 1) || userState(rep, 2) != UserTrayClosed {
		t.Fatalf("user %q", userState(rep, 2))
	}
	g.nothingRuns(rep, rep.State)
}
