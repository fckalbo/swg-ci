package activity

import (
	"context"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// AS-5 follow-up (RULING (CTO) W7 AS-5/AS-7 QUESTIONS): a "Run as administrator" start is created
// by a service, so its event carries a service SID (S-1-5-18). In a session the sensor records,
// the worker reads the new process's token user once and records the person; a process already
// gone is counted lost, never recorded as SYSTEM and never dropped silently. SYNTHETIC PIDs, SIDs
// and files.

const elevatedImage = `\Device\HarddiskVolume3\Program Files\Example\admin-tool.exe`

func elevatedStart(pid, session uint32) synthStart {
	return synthStart{pid: pid, parent: 900, session: session, created: filetimeOf(t0.Add(3 * time.Second)), image: elevatedImage}
}

func (g *etwRig) deliverAs(sid string, s synthStart) {
	g.t.Helper()
	g.calls.deliver(g.t, newSynthRecord(2, s.payload(g.t, 2), sidBytes(g.t, sid)))
}

func (g *etwRig) flushEvents() []domain.ActivityEvent {
	g.t.Helper()
	g.clock.Add(11 * time.Minute)
	post := &fakePoster{}
	if err := g.s.Flush(context.Background(), post, "tok"); err != nil {
		g.t.Fatal(err)
	}
	return post.events()
}

func TestAnElevatedStartIsRecordedForThePerson(t *testing.T) {
	g := newETWRig(t)
	g.os.add(`C:\Program Files\Example\admin-tool.exe`, &fakeFile{size: 4, content: []byte("adm!")})
	g.os.users = map[uint32]string{5151: sidOne}
	g.on()
	s := elevatedStart(5151, 2)
	g.deliverAs(sidLocal, s)
	eventually(t, "the row", func() bool { return g.openRows() == 1 })
	evs := g.flushEvents()
	if len(evs) != 1 || evs[0].UserSID != sidOne || evs[0].UserAccount != acctOne || evs[0].SessionID != 2 {
		t.Fatalf("events %+v", evs)
	}
	if evs[0].Program.Path != `%PROGRAMFILES%\Example\admin-tool.exe` || evs[0].Program.HashStatus != hashOK {
		t.Fatalf("program %+v", evs[0].Program)
	}
	if g.os.count(&g.os.userCalls) != 1 || g.os.userAsked[0] != [2]int64{5151, int64(s.created)} {
		t.Fatalf("token reads %d %v: want one, for that PID and create time", g.os.userCalls, g.os.userAsked)
	}
	if n := g.s.Counters().EtwLost; n != 0 {
		t.Fatalf("etw_lost %d", n)
	}
}

func TestAnElevatedStartOfAGoneProcessIsCountedLost(t *testing.T) {
	g := newETWRig(t)
	g.os.add(`C:\Program Files\Example\admin-tool.exe`, &fakeFile{size: 4, content: []byte("adm!")})
	g.os.users = map[uint32]string{} // 6161 has already exited
	g.on()
	g.deliverAs(sidLocal, elevatedStart(6161, 2))
	eventually(t, "etw_lost 1", func() bool { return g.s.Counters().EtwLost == 1 })
	if g.openRows() != 0 || len(g.flushEvents()) != 0 {
		t.Fatal("a start whose user could not be read was recorded")
	}
	if g.os.count(&g.os.userCalls) != 1 || g.os.count(&g.os.stats) != 0 {
		t.Fatalf("token reads %d, stats %d", g.os.userCalls, g.os.stats)
	}
}

// One open per such start, none for a session nobody records, none for a normal start.
func TestNoProcessIsOpenedOutsideARecordedSessionOrForANormalStart(t *testing.T) {
	g := newETWRig(t)
	g.os.add(`C:\Program Files\Example\admin-tool.exe`, &fakeFile{size: 4, content: []byte("adm!")})
	g.os.users = map[uint32]string{7171: sidTwo, 7272: sidOne, 7373: sidOne}
	g.on()                                        // user one collects in session 2; user two (session 3) is not listed
	g.deliverAs(sidLocal, elevatedStart(7171, 3)) // session 3: nobody recorded
	g.deliverAs(sidLocal, elevatedStart(7272, 4)) // session 4: no such session
	g.deliverAs(sidOne, elevatedStart(7373, 2))   // a normal start of the person
	eventually(t, "the normal row", func() bool { return g.openRows() == 1 })
	if n := g.os.count(&g.os.userCalls); n != 0 {
		t.Fatalf("%d process opens, want 0", n)
	}
	if n := g.s.Counters().EtwLost; n != 0 {
		t.Fatalf("etw_lost %d", n)
	}
}

func TestATokenUserThatIsAServiceIsDroppedAsToday(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	o.add(`C:\x.exe`, &fakeFile{size: 3, content: []byte("abc")})
	o.users = map[uint32]string{1: sidLocal, 2: "S-1-5-80-1-2-3-4-5"}
	recorded := func(int) bool { return true }
	for pid := uint32(1); pid <= 2; pid++ {
		s := slotFor(t, sidLocal, 2, `\Device\HarddiskVolume3\x.exe`, t0)
		s.pid = pid
		if _, out := e.programFor(context.Background(), s, nil, recorded); out != startDropped {
			t.Fatalf("pid %d: outcome %d, want dropped (not lost, not kept)", pid, out)
		}
	}
	if o.count(&o.stats) != 0 {
		t.Fatal("a service's file was read")
	}
}

func TestAnElevatedStartAsSomeoneElseFollowsTheSensor(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	o.add(`C:\x.exe`, &fakeFile{size: 3, content: []byte("abc")})
	o.users = map[uint32]string{9: sidTwo} // runas another person in user one's session
	s := slotFor(t, sidLocal, 2, `\Device\HarddiskVolume3\x.exe`, t0)
	s.pid = 9
	wants := func(_ int, sid string) bool { return sid == sidOne }
	if _, out := e.programFor(context.Background(), s, wants, func(int) bool { return true }); out != startDropped {
		t.Fatalf("outcome %d, want dropped", out)
	}
	if o.count(&o.stats) != 0 {
		t.Fatal("the file of a person not recorded was read")
	}
}

// Without the sensor's session check (not wired), no process is opened: towards privacy.
func TestWithoutTheSessionCheckNoProcessIsOpened(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	o.users = map[uint32]string{4242: sidOne}
	if _, out := e.programFor(context.Background(), slotFor(t, sidLocal, 2, `\Device\HarddiskVolume3\x.exe`, t0), nil, nil); out != startDropped {
		t.Fatalf("outcome %d", out)
	}
	if o.count(&o.userCalls) != 0 {
		t.Fatal("a process was opened")
	}
}

func TestSensorWantsSessionFollowsTheGate(t *testing.T) {
	g := newRig(t)
	g.sess.list = append(g.sess.list, domain.SessionUser{SID: sidTwo, Account: acctTwo, SessionID: 3})
	if g.s.WantsSession(KindProgramStart, 2) {
		t.Fatal("off, yet session 2 is wanted")
	}
	g.collecting() // user one in session 2
	if !g.s.WantsSession(KindProgramStart, 2) || g.s.WantsSession(KindProgramStart, 3) || g.s.WantsSession(KindProgramStart, 0) {
		t.Fatal("session 2 only")
	}
	if g.s.WantsSession("keystrokes", 2) {
		t.Fatal("an unknown kind is wanted")
	}
	g.trays.closed[2] = true
	if g.s.WantsSession(KindProgramStart, 2) {
		t.Fatal("tray closed, yet wanted")
	}
	g.trays.closed[2] = false
	g.apply(offPolicy)
	if g.s.WantsSession(KindProgramStart, 2) {
		t.Fatal("off, yet wanted")
	}
}

// The worker's added cost per start (report §7): a normal start and an elevated one, the file's
// hash cached, against the fake PC. The token read itself is a Windows call, measured in the lab.
func benchStart(b *testing.B, sid string) {
	o := newFakeOS(nil)
	o.add(`C:\x.exe`, &fakeFile{size: 3, content: []byte("abc")})
	o.users = map[uint32]string{4242: sidOne}
	e := newEnricher(o)
	s := slotFor(b, sid, 2, `\Device\HarddiskVolume3\x.exe`, t0)
	wants := func(_ int, sid string) bool { return sid == sidOne }
	recorded := func(int) bool { return true }
	if _, out := e.programFor(context.Background(), s, wants, recorded); out != startKept {
		b.Fatalf("outcome %d", out)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.programFor(context.Background(), s, wants, recorded)
	}
}

func BenchmarkWorkerNormalStart(b *testing.B)   { benchStart(b, sidOne) }
func BenchmarkWorkerElevatedStart(b *testing.B) { benchStart(b, sidLocal) }
