package activity

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 integration: the AS-4 fixes AS-5 found (build plan §10). Synthetic SIDs, names and paths only.

// cutCheck: got is whole UTF-8, at most limit bytes, a prefix of in, and cut no shorter than one
// character below the limit.
func cutCheck(t *testing.T, field, in, got string, limit int) {
	t.Helper()
	if !utf8.ValidString(got) || strings.ContainsRune(got, utf8.RuneError) {
		t.Fatalf("%s: cut splits a character: %q", field, got[max(0, len(got)-6):])
	}
	if len(got) > limit || !strings.HasPrefix(in, got) || len(got) <= limit-utf8.UTFMax {
		t.Fatalf("%s: %d bytes (limit %d), prefix=%v", field, len(got), limit, strings.HasPrefix(in, got))
	}
}

// cut() cuts on a character boundary: a multi-byte file name, path and drive label, and a program's
// publisher and original name, each longer than the limit at a point inside a character.
func TestTheCutKeepsWholeCharacters(t *testing.T) {
	g := newRig(t)
	g.collecting()
	name := strings.Repeat("€", 100)          // 300 bytes; 256 falls inside the 86th euro sign
	path := `E:\` + strings.Repeat("日本", 200) // 1203 bytes; 1024 falls inside a character
	label := "Clé " + strings.Repeat("€", 100)
	account := `EXAMPLE\` + strings.Repeat("é€", 60)
	f := usb("x")
	f.File.Name, f.File.Path, f.File.DestLabel, f.UserAccount = name, path, label, account
	g.emit(f)
	p := prog(`C:\Program Files\Example\tool.exe`)
	p.Program.Publisher, p.Program.OriginalName = "Société "+strings.Repeat("€", 100), strings.Repeat("日", 100)
	g.emit(p)
	got := g.flushAll(&fakePoster{})
	if len(got) != 2 {
		t.Fatalf("%d events, want 2", len(got))
	}
	for _, ev := range got {
		switch ev.Kind {
		case KindFileUSB:
			cutCheck(t, "file name", name, ev.File.Name, MaxName)
			cutCheck(t, "file path", path, ev.File.Path, MaxPath)
			cutCheck(t, "dest label", label, ev.File.DestLabel, MaxName)
			cutCheck(t, "account", account, ev.UserAccount, MaxName)
		case KindProgramStart:
			cutCheck(t, "publisher", p.Program.Publisher, ev.Program.Publisher, MaxName)
			cutCheck(t, "original name", p.Program.OriginalName, ev.Program.OriginalName, MaxName)
		default:
			t.Fatalf("kind %q", ev.Kind)
		}
	}
}

// failingSource is a source whose Start fails while fail is set (the service may not start a trace).
type failingSource struct {
	mu      sync.Mutex
	fail    bool
	running bool
	starts  int
}

func (f *failingSource) Start(func(Raw)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if f.fail {
		return errors.New("synthetic: access denied")
	}
	f.running = true
	return nil
}

func (f *failingSource) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	return nil
}

func (f *failingSource) Running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

func (f *failingSource) set(fail, running bool) {
	f.mu.Lock()
	f.fail, f.running = fail, running
	f.mu.Unlock()
}

// captureLog sends the standard logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })
	return &buf
}

// A source whose Start fails is a start failure: tried again each tick, logged once, never read as
// "stopped outside the agent" and never counted in source_restarts. A source that did start and is
// then stopped by someone else is still counted (AG-T11).
func TestASourceWhoseStartFailsIsAStartFailureLoggedOnce(t *testing.T) {
	logs := captureLog(t)
	g := newRig(t)
	bad := &failingSource{fail: true}
	g.s = New(Config{
		Dir: g.dir, Key: func() ([]byte, error) { return []byte("0123456789abcdef0123456789abcdef"), nil },
		Now: g.clock.Now, Sources: []Source{bad}, Sessions: g.sess, Trays: g.trays,
	})
	on := policyJSON([]string{sidOne}, nil, 1)
	var rep domain.ActivityReport
	for i := 0; i < 4; i++ {
		rep = g.apply(on)
	}
	if bad.starts != 4 {
		t.Fatalf("Start called %d times in 4 ticks, want one try per tick", bad.starts)
	}
	if rep.Sensor == nil || rep.Sensor.SourceRestarts != 0 {
		t.Fatalf("a source that never started counts as restarted: %+v", rep.Sensor)
	}
	if g.s.startFailures != 4 {
		t.Fatalf("start failures %d, want 4", g.s.startFailures)
	}
	out := logs.String()
	if n := strings.Count(out, "start source"); n != 1 {
		t.Fatalf("start failure logged %d times in 4 ticks, want once:\n%s", n, out)
	}
	if strings.Contains(out, "stopped outside the agent") {
		t.Fatalf("a start failure is logged as a stop outside the agent:\n%s", out)
	}

	bad.set(false, false) // the trace may start now
	rep = g.apply(on)
	if !bad.Running() || rep.Sensor.SourceRestarts != 0 {
		t.Fatalf("after a good start: running=%v source_restarts=%d, want true 0", bad.Running(), rep.Sensor.SourceRestarts)
	}
	bad.set(false, false) // someone stops the running session
	rep = g.apply(on)
	if rep.Sensor.SourceRestarts != 1 || !bad.Running() {
		t.Fatalf("after an outside stop: source_restarts=%d running=%v, want 1 true", rep.Sensor.SourceRestarts, bad.Running())
	}
	if n := strings.Count(logs.String(), "stopped outside the agent"); n != 1 {
		t.Fatalf("outside stop logged %d times, want 1", n)
	}
}
