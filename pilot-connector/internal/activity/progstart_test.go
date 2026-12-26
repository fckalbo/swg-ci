package activity

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// AS-5 program-start source over a faked trace API (etw_helpers_test.go). The session's calls
// and the structures handed to them are checked here, on any OS; etw_windows.go only makes the
// calls. Every event and file is SYNTHETIC.

func waitWorkers(t *testing.T, p *programStartSource) {
	t.Helper()
	done := make(chan struct{})
	go func() { p.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the enrichment worker did not end")
	}
}

func newTestSource(t *testing.T, calls *fakeCalls, o *fakeOS, opts ProgramStartOptions) *programStartSource {
	p := newProgramStartSource(&etwBackend{api: calls}, o, opts)
	t.Cleanup(func() { _ = p.Stop(); waitWorkers(t, p) })
	return p
}

func TestStartStopsAnOldSessionByNameFirst(t *testing.T) {
	calls := newFakeCalls()
	calls.sessions[SessionName] = true // left behind by a crashed service
	p := newTestSource(t, calls, newFakeOS(t), ProgramStartOptions{})
	if err := p.Start(func(Raw) {}); err != nil {
		t.Fatal(err)
	}
	want := []string{"stop " + SessionName, "start " + SessionName, "enable", "open " + SessionName}
	if got := calls.calls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %v\nwant  %v", got, want)
	}
	if !p.Running() || !calls.running(SessionName) {
		t.Fatal("not running")
	}
}

func TestTheSessionAsksOnlyForTheProcessKeywordAndTheSID(t *testing.T) {
	calls := newFakeCalls()
	p := newTestSource(t, calls, newFakeOS(t), ProgramStartOptions{})
	if err := p.Start(func(Raw) {}); err != nil {
		t.Fatal(err)
	}
	if len(calls.props) != 1 || len(calls.enables) != 1 || len(calls.logfiles) != 1 {
		t.Fatalf("%d starts, %d enables, %d opens", len(calls.props), len(calls.enables), len(calls.logfiles))
	}
	sp := calls.props[0]
	if sp.LogFileMode != logFileModeRealTime || sp.LogFileNameOffset != 0 {
		t.Fatalf("log file mode %#x, file name at %d: not real time only", sp.LogFileMode, sp.LogFileNameOffset)
	}
	// W7 integration (AS-5 review P4): the numeric value too, so a changed constant fails here.
	// 0x00000100 is EVENT_TRACE_REAL_TIME_MODE alone: no .etl file and no other mode bit.
	if sp.LogFileMode != 0x00000100 {
		t.Fatalf("log file mode %#x, want 0x00000100 (EVENT_TRACE_REAL_TIME_MODE) only", sp.LogFileMode)
	}
	if sp.BufferSize != 64 || sp.MinimumBuffers != 16 || sp.MaximumBuffers != 16 {
		t.Fatalf("buffers %d × %d KiB (max %d), want 16 × 64", sp.MinimumBuffers, sp.BufferSize, sp.MaximumBuffers)
	}
	if sp.EnableFlags != 0 {
		t.Fatalf("kernel flags %#x", sp.EnableFlags)
	}
	if sp.LoggerNameOffset == 0 || sp.Wnode.BufferSize < sp.LoggerNameOffset+uint32(2*len(SessionName)+2) {
		t.Fatalf("no room for the session name (offset %d, size %d)", sp.LoggerNameOffset, sp.Wnode.BufferSize)
	}
	en := calls.enables[0]
	if en.Provider != kernelProcessProvider {
		t.Fatalf("provider %+v", en.Provider)
	}
	if en.Any != 0x10 || en.All != 0 || en.Level != 4 {
		t.Fatalf("keywords any %#x all %#x level %d, want the process keyword only", en.Any, en.All, en.Level)
	}
	if en.Params.EnableProperty != 0x1 || en.Params.FilterDescCount != 0 || en.Params.EnableFilterDesc != nil || en.Params.Version != 2 {
		t.Fatalf("enable parameters %+v, want the SID option only", en.Params)
	}
	lf := calls.logfiles[0]
	if lf.LogFileName != nil || lf.TraceMode != traceModeRealTime|traceModeEventRecord || utf16Ptr(lf.LoggerName) != "Amastan-Activity" {
		t.Fatalf("consumer: file %v mode %#x name %q", lf.LogFileName, lf.TraceMode, utf16Ptr(lf.LoggerName))
	}
	if SessionName != "Amastan-Activity" {
		t.Fatal(SessionName)
	}
}

func TestStopLeavesNothingBehind(t *testing.T) {
	calls := newFakeCalls()
	p := newTestSource(t, calls, newFakeOS(t), ProgramStartOptions{})
	if err := p.Start(func(Raw) {}); err != nil {
		t.Fatal(err)
	}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	got := calls.calls()
	if tail := got[len(got)-2:]; !reflect.DeepEqual(tail, []string{"stop " + SessionName, "close"}) {
		t.Fatalf("stop calls %v", tail)
	}
	if calls.running(SessionName) || p.Running() {
		t.Fatal("a session is left")
	}
	waitWorkers(t, p) // no worker either (design §3.11: nobody enabled, nothing runs)
	if err := p.Stop(); err != nil || len(calls.calls()) != len(got) {
		t.Fatal("a second stop called the trace API again")
	}
}

func TestASessionStartedMeanwhileIsStoppedAndStartedAgain(t *testing.T) {
	calls := newFakeCalls()
	calls.existsOnce = true
	p := newTestSource(t, calls, newFakeOS(t), ProgramStartOptions{})
	if err := p.Start(func(Raw) {}); err != nil {
		t.Fatal(err)
	}
	want := []string{"stop " + SessionName, "start " + SessionName, "stop " + SessionName, "start " + SessionName, "enable", "open " + SessionName}
	if got := calls.calls(); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls %v", got)
	}
}

func TestAFailedEnableLeavesNoSession(t *testing.T) {
	calls := newFakeCalls()
	calls.enableErr = errors.New("synthetic enable failure")
	p := newTestSource(t, calls, newFakeOS(t), ProgramStartOptions{})
	if err := p.Start(func(Raw) {}); err == nil {
		t.Fatal("started")
	}
	if calls.running(SessionName) || p.Running() {
		t.Fatal("a session is left after a failed enable")
	}
	waitWorkers(t, p)
}

func TestASessionStoppedOutsideReadsNotRunningAndStartsCleanly(t *testing.T) {
	calls := newFakeCalls()
	p := newTestSource(t, calls, newFakeOS(t), ProgramStartOptions{})
	if err := p.Start(func(Raw) {}); err != nil {
		t.Fatal(err)
	}
	calls.stopOutside()
	eventually(t, "Running to read false", func() bool { return !p.Running() })
	if err := p.Start(func(Raw) {}); err != nil {
		t.Fatal(err)
	}
	got := calls.calls()[4:]
	want := []string{"stop " + SessionName, "close", "stop " + SessionName, "start " + SessionName, "enable", "open " + SessionName}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("restart calls %v\nwant %v", got, want)
	}
	if !p.Running() {
		t.Fatal("not running after the restart")
	}
}

// Stop runs under the sensor's lock. A worker blocked handing an event to the sensor must not
// hold it up.
func TestStopDoesNotWaitForABusyWorker(t *testing.T) {
	calls := newFakeCalls()
	o := newFakeOS(t)
	o.add(`C:\x.exe`, &fakeFile{size: 3, content: []byte("abc")})
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	p := newTestSource(t, calls, o, ProgramStartOptions{})
	if err := p.Start(func(Raw) { entered <- struct{}{}; <-release }); err != nil {
		t.Fatal(err)
	}
	calls.deliver(t, newSynthRecord(2, synthStart{pid: 1, session: 2, image: `\Device\HarddiskVolume3\x.exe`}.payload(t, 2), sidBytes(t, sidOne)))
	<-entered
	stopped := make(chan error, 1)
	go func() { stopped <- p.Stop() }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop waited for the worker")
	}
	close(release)
	waitWorkers(t, p)
}

type lostCounter struct {
	mu sync.Mutex
	n  int64
}

func (l *lostCounter) add(n int64) { l.mu.Lock(); l.n += n; l.mu.Unlock() }
func (l *lostCounter) get() int64  { l.mu.Lock(); defer l.mu.Unlock(); return l.n }

func TestRingOverflowAndUnreadableEventsAreCountedLost(t *testing.T) {
	calls := newFakeCalls()
	o := newFakeOS(t)
	o.add(`C:\x.exe`, &fakeFile{size: 3, content: []byte("abc")})
	lost := &lostCounter{}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	p := newTestSource(t, calls, o, ProgramStartOptions{Lost: lost.add})
	p.ringSize = 2
	if err := p.Start(func(Raw) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}); err != nil {
		t.Fatal(err)
	}
	ev := newSynthRecord(2, synthStart{pid: 1, session: 2, image: `\Device\HarddiskVolume3\x.exe`}.payload(t, 2), sidBytes(t, sidOne))
	calls.deliver(t, ev)
	<-entered // the worker holds one, blocked in the sink
	for i := 0; i < 7; i++ {
		calls.deliver(t, ev) // 2 fit, 5 overflow
	}
	calls.deliver(t, newSynthRecord(2, nil, sidBytes(t, sidOne))) // 1 unreadable
	close(release)
	eventually(t, "6 lost", func() bool { return lost.get() == 6 })
}

func TestTheSessionsLostCountReachesTheSensor(t *testing.T) {
	g := newETWRig(t)
	g.calls.mu.Lock()
	g.calls.lostNow = 7
	g.calls.mu.Unlock()
	g.src.queryEvery = 5 * time.Millisecond
	g.on()
	eventually(t, "etw_lost 7", func() bool { return g.s.Counters().EtwLost == 7 })
	// The stop's final count comes in through Apply (under the sensor's lock): no deadlock.
	g.calls.mu.Lock()
	g.calls.lostAtStop = 9
	g.calls.mu.Unlock()
	g.s.Apply(context.Background(), offPolicy, true)
	eventually(t, "etw_lost 9", func() bool { return g.s.Counters().EtwLost == 9 })
	if g.src.Running() || g.calls.running(SessionName) {
		t.Fatal("the session runs after off")
	}
	waitWorkers(t, g.src)
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// --- Through the real sensor -------------------------------------------------------------------

type etwRig struct {
	t     *testing.T
	clock *clock
	calls *fakeCalls
	os    *fakeOS
	src   *programStartSource
	sess  *fakeSessions
	s     *Sensor
}

func newETWRig(t *testing.T) *etwRig {
	g := &etwRig{t: t, clock: &clock{now: t0}, calls: newFakeCalls(), os: newFakeOS(t),
		sess: &fakeSessions{list: []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}, {SID: sidTwo, Account: acctTwo, SessionID: 3}}}}
	var sensor *Sensor
	g.src = newTestSource(t, g.calls, g.os, ProgramStartOptions{
		Lost:  func(n int64) { sensor.NoteLost(n) },
		Wants: func(id int, sid string) bool { return sensor.Wants(KindProgramStart, id, sid) },
		// AS-5 follow-up: elevated starts read the token user only in a session the sensor records.
		Session: func(id int) bool { return sensor.WantsSession(KindProgramStart, id) },
	})
	ids := 0
	sensor = New(Config{
		Dir: t.TempDir(), Key: func() ([]byte, error) { return []byte("0123456789abcdef0123456789abcdef"), nil },
		Now: g.clock.Now, Sources: []Source{g.src}, Sessions: g.sess, Trays: &fakeTrays{closed: map[int]bool{}},
		NewID:  func() string { ids++; return fmt.Sprintf("00000000-0000-4000-8000-%012d", ids) },
		BootID: "6f1c2b9e-0d4a-4d7e-9a51-3c2f8e0b7a10",
	})
	g.s = sensor
	return g
}

// on: user one enabled and collecting in session 2; user two (session 3) is not listed.
func (g *etwRig) on() {
	g.t.Helper()
	g.s.Apply(context.Background(), policyJSON([]string{sidOne}, nil, 1), true)
	if !g.s.AckNotice(2, 1) {
		g.t.Fatal("ack refused")
	}
	if rep := g.s.Apply(context.Background(), policyJSON([]string{sidOne}, nil, 1), true); rep.State != domain.ActivityCollecting {
		g.t.Fatalf("state %s", rep.State)
	}
}

func (g *etwRig) openRows() int {
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	return len(g.s.collapse.open)
}

func TestTheSensorRunsTheSessionOnlyWhileSomeoneIsEnabled(t *testing.T) {
	g := newETWRig(t)
	// On, for someone with no session on this PC: armed for nobody here.
	g.s.Apply(context.Background(), policyJSON([]string{"S-1-5-21-1000000001-1000000002-1000000003-1199"}, nil, 1), true)
	if g.src.Running() || len(g.calls.calls()) != 0 {
		t.Fatalf("armed for nobody started a session: %v", g.calls.calls())
	}
	g.on()
	if !g.src.Running() || !g.calls.running(SessionName) {
		t.Fatal("collecting without a session")
	}
	g.s.Apply(context.Background(), offPolicy, true)
	if g.src.Running() || g.calls.running(SessionName) {
		t.Fatal("off left the session")
	}
	waitWorkers(t, g.src)
}

func TestAProgramStartReachesTheSpoolEnriched(t *testing.T) {
	g := newETWRig(t)
	content := []byte("synthetic example program")
	g.os.add(`C:\Users\user.one\AppData\Local\Example\example.exe`, &fakeFile{size: int64(len(content)), mtime: 5, content: content})
	g.os.add(`C:\Users\user.two\tool.exe`, &fakeFile{size: 3, content: []byte("abc")})
	g.on()
	at := t0.Add(2 * time.Second)
	one := synthStart{pid: 4242, parent: 1000, session: 2, created: filetimeOf(at), image: `\Device\HarddiskVolume3\Users\user.one\AppData\Local\Example\example.exe`}
	two := synthStart{pid: 4343, parent: 1001, session: 3, created: filetimeOf(at), image: `\Device\HarddiskVolume3\Users\user.two\tool.exe`}
	g.calls.deliver(t, newSynthRecord(2, two.payload(t, 2), sidBytes(t, sidTwo)))
	g.calls.deliver(t, newSynthRecord(2, one.payload(t, 2), sidBytes(t, sidOne)))
	eventually(t, "the row", func() bool { return g.openRows() == 1 })

	g.os.mu.Lock()
	opened := append([]string(nil), g.os.opened...)
	g.os.mu.Unlock()
	for _, p := range opened {
		if strings.Contains(strings.ToLower(p), "user.two") {
			t.Fatalf("a file of a person not enabled was read: %s", p)
		}
	}
	g.clock.Add(11 * time.Minute)
	post := &fakePoster{}
	if err := g.s.Flush(context.Background(), post, "tok"); err != nil {
		t.Fatal(err)
	}
	evs := post.events()
	if len(evs) != 1 {
		t.Fatalf("%d events, want 1", len(evs))
	}
	ev := evs[0]
	sum := fmt.Sprintf("%x", sha256Sum(content))
	want := domain.ActivityProgram{
		Name: "example.exe", Path: `%USERPROFILE%\AppData\Local\Example\example.exe`,
		SHA256: sum, HashStatus: "ok", Size: int64(len(content)),
		Signature: "embedded", Publisher: "Example Publisher", OriginalName: "Example.exe",
	}
	if ev.Kind != KindProgramStart || ev.Program == nil || *ev.Program != want || ev.File != nil {
		t.Fatalf("event %+v\nprogram %+v\nwant    %+v", ev, ev.Program, want)
	}
	if ev.UserSID != sidOne || ev.UserAccount != acctOne || ev.SessionID != 2 || ev.OccurredAt != stamp(at) {
		t.Fatalf("event %+v", ev)
	}
}
