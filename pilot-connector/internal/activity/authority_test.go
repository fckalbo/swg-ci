package activity

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// CTO RULING W7 AS-4 §6.1 and §6.3: "armed" sends only session_users and counters; an
// unauthenticated answer is never acted on (neither off nor on); the last authenticated block
// expires after 24 hours, which stops collection but keeps the spool; an authenticated off still
// deletes; spool rows past the retention maximum are deleted on the PC in every state.

func (g *rig) forged(raw []byte) domain.ActivityReport {
	return g.s.Apply(context.Background(), raw, false)
}

// spoolRows opens the spool the way a flush does (test-only reader).
func (g *rig) spoolRows() int {
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	frames, err := g.s.loadLocked()
	if err != nil {
		g.t.Fatal(err)
	}
	return len(frames)
}

// §6.1: armed reports the session users (each "not_listed") and the counters, and nothing else
// happens: no row, no spool, the key never read. With on:false no session user is ever sent.
func TestArmedSendsOnlySessionUsersAndCounters(t *testing.T) {
	g := newRig(t)
	rep := g.apply(policyJSON(nil, nil, 1))
	if rep.State != domain.ActivityArmed || rep.Sensor == nil || *rep.Sensor != (domain.ActivitySensor{}) {
		t.Fatalf("report %+v", rep)
	}
	if len(rep.SessionUsers) != 1 || rep.SessionUsers[0].SID != sidOne || rep.SessionUsers[0].State != UserNotListed {
		t.Fatalf("session users %+v", rep.SessionUsers)
	}
	g.nothingRuns(rep, domain.ActivityArmed)
	if rep := g.apply(offPolicy); rep.SessionUsers != nil {
		t.Fatalf("session users sent with on:false: %+v", rep.SessionUsers)
	}
}

// §6.3: a forged off (not over the pinned channel) deletes nothing and stops nothing.
func TestAForgedOffDeletesNothing(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	for _, raw := range [][]byte{offPolicy, nil, []byte(`{"v":2,"on":true}`)} {
		rep := g.forged(raw)
		if rep.State != domain.ActivityCollecting || !g.src.Running() {
			t.Fatalf("forged %s: state %q running=%v", raw, rep.State, g.src.Running())
		}
		if rep.Sensor.DeletedOnOff != 0 || g.spoolRows() != 1 {
			t.Fatalf("forged %s deleted rows: %+v", raw, rep.Sensor)
		}
	}
	g.emit(prog(`%PROGRAMFILES%\Example\b.exe`))
	if got := g.flushAll(&fakePoster{}); len(got) != 2 {
		t.Fatalf("rows %+v", got)
	}
}

// §6.3: a forged on starts nothing: not on a fresh service, not after an authenticated off.
func TestAForgedOnStartsNothing(t *testing.T) {
	g := newRig(t)
	g.nothingRuns(g.forged(policyJSON([]string{sidOne}, nil, 1)), domain.ActivityOff)
	if g.s.AckNotice(2, 1) {
		t.Fatal("an ack was taken on a forged on")
	}
	g.apply(offPolicy)
	g.nothingRuns(g.forged(policyJSON([]string{sidOne}, nil, 1)), domain.ActivityOff)
	// A forged on with another user list does not change who is enabled either.
	g2 := newRig(t)
	g2.collecting()
	g2.forged(policyJSON([]string{sidTwo}, nil, 1))
	g2.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	if got := g2.flushAll(&fakePoster{}); len(got) != 1 {
		t.Fatalf("a forged user list changed the gate: %+v", got)
	}
}

// §6.3: until 24 hours after the last authenticated answer, unauthenticated or offline ticks keep
// collecting under the last authenticated block.
func TestUnauthenticatedTicksKeepTheLastBlockUntilItExpires(t *testing.T) {
	g := newRig(t)
	g.collecting()
	for i := 0; i < 23; i++ {
		g.clock.Add(time.Hour)
		if rep := g.forged(nil); rep.State != domain.ActivityCollecting {
			t.Fatalf("hour %d: state %q", i+1, rep.State)
		}
	}
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	if g.s.Counters().DroppedAge != 0 {
		t.Fatal("dropped")
	}
}

// §6.3: expiry stops collection (sources stopped, new events dropped, nothing pending) but keeps the
// encrypted spool, rows still open in memory included; an authenticated on then flushes it.
func TestExpiryStopsCollectionAndKeepsTheSpool(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.forged(nil)                                // the row closes and reaches the spool on an unauthenticated tick too
	g.emit(prog(`%PROGRAMFILES%\Example\b.exe`)) // still open in memory
	g.clock.Add(DefaultAuthExpiry)
	rep := g.forged(nil)
	if rep.State != domain.ActivityExpired || g.src.Running() {
		t.Fatalf("state %q running=%v", rep.State, g.src.Running())
	}
	if rep.Sensor.DeletedOnOff != 0 || g.spoolRows() != 2 {
		t.Fatalf("spool rows %d, sensor %+v: expiry must keep both rows", g.spoolRows(), rep.Sensor)
	}
	g.s.Ingest(prog(`%PROGRAMFILES%\Example\late.exe`))
	if g.s.AckNotice(2, 1) {
		t.Fatal("an ack was taken while expired")
	}
	p := &fakePoster{}
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil || len(p.batches) != 0 {
		t.Fatalf("flushed while expired: %d batches (%v)", len(p.batches), err)
	}
	// An authenticated on: collecting again, and the kept rows flush.
	if rep := g.apply(policyJSON([]string{sidOne}, nil, 1)); rep.State != domain.ActivityCollecting {
		t.Fatalf("state %q after an authenticated on", rep.State)
	}
	got := g.flushAll(p)
	if len(got) != 2 {
		t.Fatalf("rows after the authenticated on %+v", got)
	}
	for _, e := range got {
		if e.Program.Name == "late.exe" {
			t.Fatal("a row recorded while expired was sent")
		}
	}
}

// §6.3: an authenticated off still deletes the unsent spool at once (D16), also after expiry.
func TestAnAuthenticatedOffDeletesAfterExpiry(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(DefaultAuthExpiry + time.Minute)
	g.forged(nil)
	rep := g.apply(offPolicy)
	if rep.State != domain.ActivityOff || g.spoolExists() || rep.Sensor.DeletedOnOff != 1 {
		t.Fatalf("state %q spool=%v %+v", rep.State, g.spoolExists(), rep.Sensor)
	}
}

// §6.3: spool rows older than the retention maximum (90 days) are deleted on the PC in every state:
// expired, and a service that started with a spool and has had no authenticated answer since.
func TestSpoolRowsPastTheRetentionMaximumAreDeletedLocally(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.forged(nil)
	g.clock.Add(48 * time.Hour)
	g.forged(nil) // expired, spool kept
	if g.spoolRows() != 1 {
		t.Fatal("no spool row to age out")
	}
	g.s = g.open() // service restart: no policy yet
	g.clock.Add(time.Duration(MaxRetentionDays) * 24 * time.Hour)
	rep := g.forged(nil)
	if rep.State != domain.ActivityOff {
		t.Fatalf("state %q", rep.State)
	}
	if g.spoolExists() && g.spoolRows() != 0 {
		t.Fatal("a row older than the retention maximum is still on the PC")
	}
	if g.s.Counters().DroppedAge != 1 {
		t.Fatalf("dropped_age %+v", g.s.Counters())
	}
}

// With no spool on the PC, the age purge reads nothing (the key is not read, no file is made).
func TestThePurgeTouchesNothingWithoutASpool(t *testing.T) {
	g := newRig(t)
	for i := 0; i < 5; i++ {
		g.clock.Add(25 * time.Hour)
		g.forged(nil)
	}
	if g.keyN != 0 {
		t.Fatal("the key was read")
	}
	if entries, _ := os.ReadDir(g.dir); len(entries) != 0 {
		t.Fatalf("files %v", entries)
	}
}
