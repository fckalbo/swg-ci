package activity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-4: the gate, the notice, off, and the honesty rows HN-T01..T04 (design §3.8, §6.1, §6.7).

// nothingRuns is HN-T01..T03's "pass when", as far as a PC can show it without the appliance: no
// trace session (source never started), no spool file, nothing posted, no session users unless the
// box switch is on.
func (g *rig) nothingRuns(rep domain.ActivityReport, wantState string) {
	g.t.Helper()
	if rep.State != wantState {
		g.t.Fatalf("state %q, want %q", rep.State, wantState)
	}
	if g.src.starts != 0 || g.src.Running() {
		g.t.Fatalf("the source ran (%d starts)", g.src.starts)
	}
	if g.spoolExists() {
		g.t.Fatal("a spool file exists")
	}
	p := &fakePoster{}
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		g.t.Fatal(err)
	}
	if len(p.batches) != 0 {
		g.t.Fatalf("posted %d batches", len(p.batches))
	}
	if g.keyN != 0 {
		g.t.Fatal("the spool key was read: nothing should touch the disk")
	}
	entries, _ := os.ReadDir(g.dir)
	if len(entries) != 0 {
		g.t.Fatalf("files were written in the state folder: %v", entries)
	}
}

// HN-T01: box off. Off from a missing block, on:false, an unknown v, or an unauthenticated answer.
func TestHonestyBoxOffCollectsNothing(t *testing.T) {
	for name, apply := range map[string]func(g *rig) domain.ActivityReport{
		"missing":   func(g *rig) domain.ActivityReport { return g.apply(nil) },
		"on false":  func(g *rig) domain.ActivityReport { return g.apply(offPolicy) },
		"unknown v": func(g *rig) domain.ActivityReport { return g.apply([]byte(`{"v":2,"on":true}`)) },
		"unauthenticated": func(g *rig) domain.ActivityReport {
			return g.s.Apply(context.Background(), policyJSON([]string{sidOne}, nil, 1), false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			rep := apply(g)
			g.nothingRuns(rep, domain.ActivityOff)
			if len(rep.SessionUsers) != 0 {
				t.Fatalf("session users sent while off: %v", rep.SessionUsers)
			}
		})
	}
}

// HN-T02: box on, no group on for this PC's people: the appliance lists no user. The PC reports
// its session users (so the appliance can decide) and nothing else runs. The design's "same as
// HN-T01" holds for every row but the state, which is "armed", not "off".
func TestHonestyGroupOffCollectsNothing(t *testing.T) {
	g := newRig(t)
	rep := g.apply(policyJSON(nil, nil, 1))
	g.nothingRuns(rep, domain.ActivityArmed)
	if len(rep.SessionUsers) != 1 || rep.SessionUsers[0].SID != sidOne {
		t.Fatalf("session users %v", rep.SessionUsers)
	}
}

// HN-T03: a group is on, the signed-in user is not in it: no notice, nothing runs.
func TestHonestyUserNotInTheGroupCollectsNothing(t *testing.T) {
	g := newRig(t)
	rep := g.apply(policyJSON([]string{sidTwo}, nil, 1))
	g.nothingRuns(rep, domain.ActivityArmed)
	if _, pending := g.s.PendingNotice(2); pending {
		t.Fatal("a notice is pending for a user who is not in the group")
	}
	if g.s.AckNotice(2, 1) {
		t.Fatal("an ack was taken for a user who is not in the group")
	}
}

// HN-T04 and AG-T08: on, but the tray never showed the notice. The source may run (pre-notice) but
// nothing reaches the disk, and after the 2-minute window nothing is kept, even in memory.
func TestHonestyNoNoticeNoRecord(t *testing.T) {
	g := newRig(t)
	rep := g.apply(policyJSON([]string{sidOne}, nil, 1))
	if rep.State != domain.ActivityNoticePending || !g.src.Running() {
		t.Fatalf("state %q running=%v, want notice_pending with the source running", rep.State, g.src.Running())
	}
	if n, ok := g.s.PendingNotice(2); !ok || n.Version != 1 {
		t.Fatalf("pending notice %+v %v", n, ok)
	}
	for i := 0; i < 10; i++ {
		g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
		g.clock.Add(time.Minute)
		g.apply(policyJSON([]string{sidOne}, nil, 1))
	}
	if g.spoolExists() || g.keyN != 0 {
		t.Fatal("rows reached the disk before the notice was shown")
	}
	if got := g.s.buffered(2); got != 0 {
		// The events of minutes 0-7 are older than 2 minutes: gone. Minute 8 and 9 may wait.
		if got > 2 {
			t.Fatalf("%d events kept in memory past the 2-minute window", got)
		}
	}
	p := &fakePoster{}
	g.clock.Add(3 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	if got := g.s.buffered(2); got != 0 {
		t.Fatalf("%d events kept in memory after 2 minutes without the notice", got)
	}
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil || len(p.batches) != 0 {
		t.Fatalf("posted %d batches (%v)", len(p.batches), err)
	}
}

// AG-T08: the events seen in the 2 minutes before the ack are kept when the ack comes.
func TestEventsBeforeTheAckAreKeptOnTheAck(t *testing.T) {
	g := newRig(t)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(30 * time.Second)
	if g.s.AckNotice(2, 2) {
		t.Fatal("an ack for another notice version was taken")
	}
	if !g.s.AckNotice(2, 1) {
		t.Fatal("ack refused")
	}
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 || got[0].Program.Name != "a.exe" || got[0].SessionID != 2 || got[0].UserSID != sidOne {
		t.Fatalf("rows %+v", got)
	}
}

// AG-T02: each switch alone keeps it off: box (on:false), the user list, the session, the notice.
func TestGateOrderEachSwitchAloneKeepsItOff(t *testing.T) {
	for name, c := range map[string]struct {
		policy  []byte
		session []domain.SessionUser
		ack     bool
	}{
		"box off":    {offPolicy, []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}}, true},
		"not listed": {policyJSON([]string{sidTwo}, nil, 1), []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}}, true},
		"no session": {policyJSON([]string{sidOne}, nil, 1), nil, true},
		"no notice":  {policyJSON([]string{sidOne}, nil, 1), []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.sess.list = c.session
			g.apply(c.policy)
			if c.ack {
				g.s.AckNotice(2, 1)
			}
			rep := g.apply(c.policy)
			if rep.State == domain.ActivityCollecting {
				t.Fatal("collecting")
			}
			if g.src.Running() {
				g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
			}
			if got := g.flushAll(&fakePoster{}); len(got) != 0 {
				t.Fatalf("rows %+v", got)
			}
		})
	}
}

// AG-T03: two sessions, one enabled: only the enabled session's events pass, and an event that
// names the enabled session with another user's SID is dropped.
func TestTwoSessionsOnlyTheEnabledOnePasses(t *testing.T) {
	g := newRig(t)
	g.sess.list = []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}, {SID: sidTwo, Account: acctTwo, SessionID: 3}}
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\one.exe`))
	other := prog(`%PROGRAMFILES%\Example\two.exe`)
	other.SessionID, other.UserSID, other.UserAccount = 3, sidTwo, acctTwo
	g.emit(other)
	forged := prog(`%PROGRAMFILES%\Example\forged.exe`)
	forged.UserSID = sidTwo
	g.emit(forged)
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 || got[0].Program.Name != "one.exe" {
		t.Fatalf("rows %+v", got)
	}
	if !g.s.AckNotice(2, 1) || g.s.AckNotice(3, 1) {
		t.Fatal("ack must be taken for the enabled session only")
	}
}

// AG-T04: service accounts and session 0 are dropped before anything else, and never listed in
// the heartbeat's session users.
func TestServiceAccountsAndSessionZeroAreDropped(t *testing.T) {
	g := newRig(t)
	g.sess.list = []domain.SessionUser{
		{SID: sidOne, Account: acctOne, SessionID: 2},
		{SID: sidLocal, Account: `NT AUTHORITY\SYSTEM`, SessionID: 0},
		{SID: "S-1-5-19", Account: `NT AUTHORITY\LOCAL SERVICE`, SessionID: 2},
		{SID: "S-1-5-20", Account: `NT AUTHORITY\NETWORK SERVICE`, SessionID: 2},
		{SID: "S-1-5-80-1-2-3-4-5", Account: `NT SERVICE\example`, SessionID: 2},
		{SID: "S-1-5-90-0-2", Account: `Window Manager\DWM-2`, SessionID: 2},
		{SID: "S-1-5-96-0-2", Account: `Font Driver Host\UMFD-2`, SessionID: 2},
		{SID: sidTwo, Account: acctTwo, SessionID: 0},
	}
	rep := g.s.Apply(context.Background(), policyJSON([]string{sidOne, sidTwo, sidLocal}, nil, 1), true)
	if len(rep.SessionUsers) != 1 || rep.SessionUsers[0].SID != sidOne {
		t.Fatalf("session users %+v", rep.SessionUsers)
	}
	g.s.AckNotice(2, 1)
	g.apply(policyJSON([]string{sidOne, sidTwo, sidLocal}, nil, 1))
	for _, r := range []Raw{
		{Kind: KindProgramStart, SessionID: 0, UserSID: sidTwo, Program: &domain.ActivityProgram{Name: "s0.exe"}},
		{Kind: KindProgramStart, SessionID: 2, UserSID: sidLocal, Program: &domain.ActivityProgram{Name: "svc.exe"}},
	} {
		g.emit(r)
	}
	if got := g.flushAll(&fakePoster{}); len(got) != 0 {
		t.Fatalf("rows %+v", got)
	}
}

// AG-T09: a user added and then removed between ticks.
func TestUserAddedThenRemovedBetweenTicks(t *testing.T) {
	g := newRig(t)
	if rep := g.apply(policyJSON(nil, nil, 1)); rep.State != domain.ActivityArmed {
		t.Fatalf("state %q", rep.State)
	}
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	rep := g.apply(policyJSON(nil, nil, 1)) // removed
	if rep.State != domain.ActivityArmed || g.src.Running() {
		t.Fatalf("state %q running=%v after the user was removed", rep.State, g.src.Running())
	}
	if g.s.AckNotice(2, 1) {
		t.Fatal("an ack was taken for a removed user")
	}
	// Added again: the notice must be shown again before anything is kept.
	if rep := g.apply(policyJSON([]string{sidOne}, nil, 1)); rep.State != domain.ActivityNoticePending {
		t.Fatalf("state %q after the user came back, want notice_pending", rep.State)
	}
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 {
		t.Fatalf("rows %+v: the row collected while enabled is sent, nothing after", got)
	}
}

// A new notice version (group, retention or contact changed) needs a new ack.
func TestANewNoticeVersionNeedsANewAck(t *testing.T) {
	g := newRig(t)
	g.collecting()
	if rep := g.apply(policyJSON([]string{sidOne}, nil, 2)); rep.State != domain.ActivityNoticePending {
		t.Fatalf("state %q after the notice changed", rep.State)
	}
}

// Kinds not listed by the appliance are not kept.
func TestKindsNotListedAreNotKept(t *testing.T) {
	g := newRig(t)
	g.apply(policyJSON([]string{sidOne}, []string{KindFileUSB}, 1))
	g.s.AckNotice(2, 1)
	g.apply(policyJSON([]string{sidOne}, []string{KindFileUSB}, 1))
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.emit(usb("report.xlsx"))
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 || got[0].Kind != KindFileUSB {
		t.Fatalf("rows %+v", got)
	}
}

// AG-T10: off stops the source, deletes the unsent spool and the quarantine, and reports how many
// rows it deleted.
func TestOffStopsTheSourceAndDeletesTheUnsentSpool(t *testing.T) {
	for name, off := range map[string]func(g *rig) domain.ActivityReport{
		"on false": func(g *rig) domain.ActivityReport { return g.apply(offPolicy) },
		// An unauthenticated off is not here: it deletes nothing (CTO ruling, authority_test.go).
	} {
		t.Run(name, func(t *testing.T) {
			g := newRig(t)
			g.collecting()
			g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
			g.emit(usb("b.xlsx"))
			g.clock.Add(11 * time.Minute)
			g.apply(policyJSON([]string{sidOne}, nil, 1)) // the rows close and reach the spool
			if !g.spoolExists() {
				t.Fatal("no spool before off")
			}
			if err := os.WriteFile(filepath.Join(g.dir, QuarantineFile), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			g.emit(prog(`%PROGRAMFILES%\Example\c.exe`)) // still open in memory
			rep := off(g)
			if rep.State != domain.ActivityOff || g.src.Running() || g.src.stops == 0 {
				t.Fatalf("state %q running=%v stops=%d", rep.State, g.src.Running(), g.src.stops)
			}
			if g.spoolExists() {
				t.Fatal("the unsent spool survived off")
			}
			if _, err := os.Stat(filepath.Join(g.dir, QuarantineFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("the quarantine survived off")
			}
			if rep.Sensor == nil || rep.Sensor.DeletedOnOff != 3 {
				t.Fatalf("deleted_on_off %+v, want 3 (2 spooled, 1 open)", rep.Sensor)
			}
			p := &fakePoster{}
			if got := g.flushAll(p); len(got) != 0 {
				t.Fatalf("rows sent after off: %+v", got)
			}
		})
	}
}

// AG-T11: a source stopped by someone else is started again on the next tick and counted.
func TestASourceStoppedByHandIsRestartedAndCounted(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.src.killedByHand()
	rep := g.apply(policyJSON([]string{sidOne}, nil, 1))
	if !g.src.Running() || g.src.starts != 2 {
		t.Fatalf("running=%v starts=%d", g.src.Running(), g.src.starts)
	}
	if rep.Sensor == nil || rep.Sensor.SourceRestarts != 1 {
		t.Fatalf("source_restarts %+v", rep.Sensor)
	}
}

// Fields longer than the contract allows are cut, never refused (design §3.4 limits).
func TestLongPathsAndNamesAreCut(t *testing.T) {
	g := newRig(t)
	g.collecting()
	long := make([]byte, 3000)
	for i := range long {
		long[i] = 'a'
	}
	r := prog(`C:\` + string(long))
	r.Program.Name = string(long)
	g.emit(r)
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 || len(got[0].Program.Path) != MaxPath || len(got[0].Program.Name) != MaxName {
		t.Fatalf("path %d name %d", len(got[0].Program.Path), len(got[0].Program.Name))
	}
}
