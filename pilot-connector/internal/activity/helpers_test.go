package activity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Fakes for the sensor tests. Every SID, account, path and hash here is synthetic.

const (
	sidOne   = "S-1-5-21-1000000001-1000000002-1000000003-1105"
	sidTwo   = "S-1-5-21-1000000001-1000000002-1000000003-1106"
	acctOne  = `EXAMPLE\user.one`
	acctTwo  = `EXAMPLE\user.two`
	sidLocal = "S-1-5-18"
)

var t0 = time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type fakeSource struct {
	mu      sync.Mutex
	running bool
	starts  int
	stops   int
	sink    func(Raw)
}

func (f *fakeSource) Start(sink func(Raw)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running, f.sink = true, sink
	f.starts++
	return nil
}

func (f *fakeSource) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running, f.sink = false, nil
	f.stops++
	return nil
}

func (f *fakeSource) Running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

// killedByHand: someone stopped the trace session outside the agent (AG-T11).
func (f *fakeSource) killedByHand() {
	f.mu.Lock()
	f.running = false
	f.mu.Unlock()
}

// fakeTrays says which sessions have the tray running (the pipe connection, AS-7). All by default.
type fakeTrays struct{ closed map[int]bool }

func (f *fakeTrays) Alive(sessionID int) bool { return !f.closed[sessionID] }

type fakeSessions struct{ list []domain.SessionUser }

func (f *fakeSessions) Interactive() []domain.SessionUser { return f.list }

type rig struct {
	t     *testing.T
	dir   string
	clock *clock
	src   *fakeSource
	sess  *fakeSessions
	trays *fakeTrays
	s     *Sensor
	ids   int
	keyN  int
}

func newRig(t *testing.T) *rig {
	t.Helper()
	g := &rig{t: t, dir: t.TempDir(), clock: &clock{now: t0}, src: &fakeSource{}, sess: &fakeSessions{}, trays: &fakeTrays{closed: map[int]bool{}}}
	g.sess.list = []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}}
	g.s = g.open()
	return g
}

// open builds a sensor on the rig's folder, as a service start does.
func (g *rig) open() *Sensor {
	return New(Config{
		Dir:      g.dir,
		Key:      func() ([]byte, error) { g.keyN++; return []byte("0123456789abcdef0123456789abcdef"), nil },
		Now:      g.clock.Now,
		Sources:  []Source{g.src},
		Sessions: g.sess,
		Trays:    g.trays,
		NewID:    func() string { g.ids++; return fmt.Sprintf("00000000-0000-4000-8000-%012d", g.ids) },
		BootID:   "6f1c2b9e-0d4a-4d7e-9a51-3c2f8e0b7a10",
	})
}

func policyJSON(users []string, kinds []string, notice int) json.RawMessage {
	type u struct {
		SID     string `json:"sid"`
		Account string `json:"account"`
	}
	var us []u
	for _, sid := range users {
		acct := acctOne
		if sid == sidTwo {
			acct = acctTwo
		}
		us = append(us, u{sid, acct})
	}
	if kinds == nil {
		kinds = []string{KindProgramStart, KindFileUSB, KindFileSync}
	}
	raw, _ := json.Marshal(map[string]any{
		"v": 1, "on": true, "users": us, "kinds": kinds, "retention_days": 30,
		"notice":     map[string]any{"version": notice, "contact": "IT desk", "lang": "en"},
		"changed_at": "2027-01-12T08:00:00.000Z",
	})
	return raw
}

// offPolicy is a whole, valid block with on:false, so only the "on" flag keeps it off (a short
// {"v":1,"on":false} would also read off for its missing notice and retention, and prove less).
var offPolicy = func() json.RawMessage {
	raw := policyJSON([]string{sidOne}, nil, 1)
	off := bytes.Replace(raw, []byte(`"on":true`), []byte(`"on":false`), 1)
	if bytes.Equal(off, raw) {
		panic("offPolicy: no on:true to turn off")
	}
	return off
}()

func (g *rig) apply(raw json.RawMessage) domain.ActivityReport {
	return g.s.Apply(context.Background(), raw, true)
}

// collecting: on for user one, notice 1 shown and acknowledged in session 2.
func (g *rig) collecting() {
	g.t.Helper()
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	if !g.s.AckNotice(2, 1) {
		g.t.Fatal("ack refused")
	}
	if rep := g.apply(policyJSON([]string{sidOne}, nil, 1)); rep.State != domain.ActivityCollecting {
		g.t.Fatalf("state %q, want collecting", rep.State)
	}
}

// winBase is the file name of a Windows path (filepath.Base does not split on \ off Windows).
func winBase(path string) string {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		return path[i+1:]
	}
	return path
}

func prog(path string) Raw {
	return Raw{Kind: KindProgramStart, SessionID: 2, UserSID: sidOne, UserAccount: acctOne,
		Program: &domain.ActivityProgram{Name: winBase(path), Path: path, SHA256: "00" + path, HashStatus: "ok", Signature: "embedded"}}
}

func usb(name string) Raw {
	return Raw{Kind: KindFileUSB, SessionID: 2, UserSID: sidOne, UserAccount: acctOne,
		File: &domain.ActivityFile{Name: name, Path: `E:\` + name, Size: 10, SHA256: "ff" + name, HashStatus: "ok", DestClass: "usb", DestLabel: "EXAMPLE USB", UserConfidence: "session"}}
}

// emit sends one event through the running source at the rig's clock.
func (g *rig) emit(r Raw) {
	g.t.Helper()
	r.At = g.clock.Now()
	g.src.mu.Lock()
	sink := g.src.sink
	g.src.mu.Unlock()
	if sink == nil {
		g.t.Fatal("the source is not running")
	}
	sink(r)
}

func (g *rig) spoolPath() string { return filepath.Join(g.dir, SpoolFile) }

func (g *rig) spoolExists() bool {
	_, err := os.Stat(g.spoolPath())
	return err == nil
}

// fakePoster is the control plane: it records batches and answers as told.
type fakePoster struct {
	mu      sync.Mutex
	batches []domain.ActivityBatch
	tokens  []string
	err     error
	answer  func(domain.ActivityBatch) domain.ActivityAnswer
}

func (p *fakePoster) PostActivityEvents(ctx context.Context, token string, b domain.ActivityBatch) (domain.ActivityAnswer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.batches = append(p.batches, b)
	p.tokens = append(p.tokens, token)
	if p.err != nil {
		return domain.ActivityAnswer{}, p.err
	}
	if p.answer != nil {
		return p.answer(b), nil
	}
	return domain.ActivityAnswer{Accepted: len(b.Events)}, nil
}

func (p *fakePoster) events() []domain.ActivityEvent {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []domain.ActivityEvent
	for _, b := range p.batches {
		out = append(out, b.Events...)
	}
	return out
}

// flushAll closes every collapse window (11 minutes on) and flushes until the spool is empty.
func (g *rig) flushAll(p *fakePoster) []domain.ActivityEvent {
	g.t.Helper()
	g.clock.Add(11 * time.Minute)
	for i := 0; i < 200; i++ {
		before := len(p.events())
		if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
			g.t.Fatalf("flush: %v", err)
		}
		if len(p.events()) == before {
			break
		}
		g.clock.Add(11 * time.Second)
	}
	return p.events()
}
