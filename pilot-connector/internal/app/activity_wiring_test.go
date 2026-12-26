package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	enginedlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
)

// W7 integration (build plan §10, §12): the sensor as app.go wires it. The ETW program-start
// source (AS-5) and DLP's file source (AS-6) are its sources, it reads the one session list DLP's
// hub also reads (AS-6 + AS-7), the pipe server's trays (AS-7), and every source asks the one
// Sensor.Wants before it reads a file. The real sensor, the real DLP engine and hub, and the real
// file source; only the OS watchers, the hash and the session list are fakes. Synthetic SIDs,
// accounts and paths only.

const (
	wiSIDOne  = "S-1-5-21-1000000001-1000000002-1000000003-1105"
	wiSIDTwo  = "S-1-5-21-1000000001-1000000002-1000000003-1106"
	wiAcctOne = `EXAMPLE\user.one`
	wiAcctTwo = `EXAMPLE\user.two`
	wiHash    = "0000000000000000000000000000000000000000000000000000000000000003"
	wiSettle  = 2 * time.Second
)

// wiRunner is one OS watcher the hub started; it runs until the hub cancels it.
type wiRunner struct {
	group   string
	onFile  func(channels.FileWrite)
	started chan struct{}
	mu      sync.Mutex
	ctx     context.Context
}

func (r *wiRunner) Run(ctx context.Context) {
	r.mu.Lock()
	r.ctx = ctx
	r.mu.Unlock()
	close(r.started)
	<-ctx.Done()
}

func (r *wiRunner) live(t *testing.T) bool {
	t.Helper()
	select {
	case <-r.started:
	case <-time.After(wiSettle):
		t.Fatalf("watcher %s never started", r.group)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ctx.Err() == nil
}

type wiSessions struct {
	mu   sync.Mutex
	list []channels.Session
}

func (s *wiSessions) Sessions() []channels.Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]channels.Session(nil), s.list...)
}

func (s *wiSessions) set(list []channels.Session) {
	s.mu.Lock()
	s.list = list
	s.mu.Unlock()
}

type wiTrays struct{}

func (wiTrays) Alive(int) bool { return true }

type wiClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *wiClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *wiClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type wiPoster struct {
	mu     sync.Mutex
	events []domain.ActivityEvent
}

func (p *wiPoster) PostActivityEvents(_ context.Context, _ string, b domain.ActivityBatch) (domain.ActivityAnswer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, b.Events...)
	return domain.ActivityAnswer{Accepted: len(b.Events)}, nil
}

func (p *wiPoster) got() []domain.ActivityEvent {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]domain.ActivityEvent(nil), p.events...)
}

// wiProgramStarts stands in for activity.NewProgramStartSource: it keeps the options app.go wired.
type wiProgramStarts struct {
	opts activity.ProgramStartOptions
	src  *wiSource
}

type wiSource struct {
	mu      sync.Mutex
	running bool
}

func (s *wiSource) Start(func(activity.Raw)) error {
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	return nil
}
func (s *wiSource) Stop() error   { s.mu.Lock(); s.running = false; s.mu.Unlock(); return nil }
func (s *wiSource) Running() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.running }

func (w *wiProgramStarts) make(o activity.ProgramStartOptions) (activity.Source, error) {
	w.opts, w.src = o, &wiSource{}
	return w.src, nil
}

type wiRig struct {
	t      *testing.T
	dir    string
	clock  *wiClock
	sess   *wiSessions
	eng    *enginedlp.Engine
	sensor *activity.Sensor
	starts *wiProgramStarts

	mu     sync.Mutex
	made   []*wiRunner
	hashed []string
}

func newWiRig(t *testing.T) *wiRig {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir()) // not enrolled: no DLP event reaches a spool here
	g := &wiRig{
		t: t, dir: t.TempDir(), clock: &wiClock{now: time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC)},
		sess:   &wiSessions{list: []channels.Session{{ID: 2, SID: wiSIDOne, Account: wiAcctOne, Console: true}}},
		starts: &wiProgramStarts{},
	}
	w := channels.TestWatchers{
		Removable: func(_ func(dlp.Event), onFile func(channels.FileWrite)) channels.Runner {
			return g.add("removable", onFile)
		},
		Sync: func(_ []string, _ channels.SessionLister, onFile func(channels.FileWrite)) channels.Runner {
			return g.add("sync", onFile)
		},
		Share: func(func(dlp.Event)) channels.Runner { return g.add("share", nil) },
		Hash: func(path string, _ int64) (string, int64, string) {
			g.mu.Lock()
			g.hashed = append(g.hashed, path)
			g.mu.Unlock()
			return wiHash, 40960, "ok"
		},
	}
	g.eng = enginedlp.NewEngineForTest(identity.NewStore(), nil, func(on channels.EventHandler) *channels.Hub {
		return channels.NewHubForTest(on, w, g.sess)
	})
	g.sensor = newSensor(sensorParts{
		Dir:           g.dir,
		Key:           func() ([]byte, error) { return []byte("0123456789abcdef0123456789abcdef"), nil },
		Now:           g.clock.Now,
		DLP:           g.eng,
		Trays:         wiTrays{},
		ProgramStarts: g.starts.make,
	})
	t.Cleanup(func() {
		g.sensor.Apply(context.Background(), wiPolicy(false, nil), true)
		_ = g.eng.StopSensors(context.Background())
	})
	return g
}

func (g *wiRig) add(group string, onFile func(channels.FileWrite)) channels.Runner {
	r := &wiRunner{group: group, onFile: onFile, started: make(chan struct{})}
	g.mu.Lock()
	g.made = append(g.made, r)
	g.mu.Unlock()
	return r
}

// live: the groups of the watchers the hub has not cancelled, sorted by group name.
func (g *wiRig) live() string {
	g.t.Helper()
	g.mu.Lock()
	made := append([]*wiRunner(nil), g.made...)
	g.mu.Unlock()
	var out []string
	for _, r := range made {
		if r.live(g.t) {
			out = append(out, r.group)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// only returns the one live watcher of a group.
func (g *wiRig) only(group string) *wiRunner {
	g.t.Helper()
	g.mu.Lock()
	made := append([]*wiRunner(nil), g.made...)
	g.mu.Unlock()
	var hit []*wiRunner
	for _, r := range made {
		if r.group == group && r.live(g.t) {
			hit = append(hit, r)
		}
	}
	if len(hit) != 1 {
		g.t.Fatalf("%d live %s watchers, want 1", len(hit), group)
	}
	return hit[0]
}

func (g *wiRig) hashes() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.hashed...)
}

func wiPolicy(on bool, kinds []string, sids ...string) json.RawMessage {
	if !on {
		return json.RawMessage(`{"v":1,"on":false}`)
	}
	if kinds == nil {
		kinds = []string{activity.KindProgramStart, activity.KindFileUSB, activity.KindFileSync}
	}
	if len(sids) == 0 {
		sids = []string{wiSIDOne}
	}
	var users []map[string]string
	for _, sid := range sids {
		acct := wiAcctOne
		if sid == wiSIDTwo {
			acct = wiAcctTwo
		}
		users = append(users, map[string]string{"sid": sid, "account": acct})
	}
	raw, _ := json.Marshal(map[string]any{
		"v": 1, "on": true, "users": users, "kinds": kinds, "retention_days": 30,
		"notice":     map[string]any{"version": 1, "contact": "IT desk", "lang": "en"},
		"changed_at": "2027-01-12T08:00:00.000Z",
	})
	return raw
}

func (g *wiRig) apply(raw json.RawMessage) domain.ActivityReport {
	return g.sensor.Apply(context.Background(), raw, true)
}

func (g *wiRig) dlpOn(channelsOff ...string) {
	g.t.Helper()
	p := domain.DLPPolicy{Visibility: true, Channels: map[string]string{}}
	for _, c := range channelsOff {
		p.Channels[c] = "off"
	}
	if err := g.eng.StartSensors(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
}

func usbAt(n int) channels.FileWrite {
	return channels.FileWrite{Path: fmt.Sprintf(`E:\report-%03d.xlsx`, n), DestClass: domain.DestUSB, DestLabel: "EXAMPLE USB", Action: "write"}
}

// stateFiles lists what the sensor's state folder holds.
func (g *wiRig) stateFiles() []string {
	g.t.Helper()
	ents, err := os.ReadDir(g.dir)
	if err != nil {
		g.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// flushAll closes every collapse window and flushes until nothing more is sent.
func (g *wiRig) flushAll() []domain.ActivityEvent {
	g.t.Helper()
	p := &wiPoster{}
	g.clock.Add(11 * time.Minute)
	g.apply(wiPolicy(true, nil))
	for i := 0; i < 20; i++ {
		before := len(p.got())
		if err := g.sensor.Flush(context.Background(), p, "tok"); err != nil {
			g.t.Fatalf("flush: %v", err)
		}
		if len(p.got()) == before {
			break
		}
		g.clock.Add(11 * time.Second)
	}
	return p.got()
}

// --- Wiring --------------------------------------------------------------------------------------

// The sensor reads the hub's session list (one list for DLP and the sensor), runs the file source
// only while activity is on for a recorded person who is signed in, and stops it when off.
func TestTheSensorRunsTheFileSourceOnlyWhileARecordedPersonIsOn(t *testing.T) {
	g := newWiRig(t)
	files := g.eng.ActivityFileSource()

	rep := g.apply(wiPolicy(true, nil, wiSIDTwo)) // on, but for someone who is not signed in here
	if len(rep.SessionUsers) != 1 || rep.SessionUsers[0].SID != wiSIDOne || rep.SessionUsers[0].SessionID != 2 {
		t.Fatalf("the sensor does not read the hub's session list: %+v", rep.SessionUsers)
	}
	if rep.State != domain.ActivityArmed || files.Running() || g.live() != "" {
		t.Fatalf("nobody recorded: state %q, file source running=%v, watchers %q", rep.State, files.Running(), g.live())
	}

	rep = g.apply(wiPolicy(true, nil)) // on for the person signed in, in session 2
	if rep.State != domain.ActivityNoticePending || !files.Running() || g.live() != "removable,sync" {
		t.Fatalf("on for a recorded person: state %q, file source running=%v, watchers %q",
			rep.State, files.Running(), g.live())
	}
	if !g.starts.src.Running() {
		t.Fatal("on for a recorded person: the program-start source is not running")
	}

	g.apply(wiPolicy(false, nil))
	if files.Running() || g.live() != "" || g.starts.src.Running() {
		t.Fatalf("off: file source running=%v, watchers %q, program starts running=%v",
			files.Running(), g.live(), g.starts.src.Running())
	}
}

// The program-start source gets the sensor's own Wants, WantsSession and NoteLost.
func TestTheProgramStartSourceAsksTheSensor(t *testing.T) {
	g := newWiRig(t)
	o := g.starts.opts
	if o.Wants == nil || o.Session == nil || o.Lost == nil {
		t.Fatalf("program-start options not wired: wants=%v session=%v lost=%v", o.Wants != nil, o.Session != nil, o.Lost != nil)
	}
	g.apply(wiPolicy(true, []string{activity.KindFileUSB}))
	if o.Wants(2, wiSIDOne) || o.Session(2) {
		t.Fatal("program starts are not a wanted kind, yet the source is told to read them")
	}
	g.apply(wiPolicy(true, nil))
	if !o.Wants(2, wiSIDOne) || !o.Session(2) {
		t.Fatal("program starts of the recorded person are not wanted")
	}
	if o.Wants(2, wiSIDTwo) || o.Wants(3, wiSIDOne) {
		t.Fatal("a start of someone else, or in another session, is wanted")
	}
	o.Lost(3)
	if n := g.sensor.Counters().EtwLost; n != 3 {
		t.Fatalf("etw_lost %d after Lost(3)", n)
	}
}

// DLP visibility turning off does not stop the sensor's watchers.
func TestDLPVisibilityOffKeepsTheSensorsWatchers(t *testing.T) {
	g := newWiRig(t)
	g.apply(wiPolicy(true, nil))
	g.dlpOn()
	if got := g.live(); got != "removable,share,sync" {
		t.Fatalf("both on: watchers %q", got)
	}
	if err := g.eng.StopSensors(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := g.live(); got != "removable,sync" || !g.eng.ActivityFileSource().Running() {
		t.Fatalf("DLP off, sensor on: watchers %q, file source running=%v; want removable,sync and true",
			got, g.eng.ActivityFileSource().Running())
	}
}

// The sensor going off does not stop DLP's watchers.
func TestTheSensorOffKeepsDLPsWatchers(t *testing.T) {
	g := newWiRig(t)
	g.dlpOn()
	g.apply(wiPolicy(true, nil))
	g.apply(wiPolicy(false, nil))
	if got := g.live(); got != "removable,share,sync" {
		t.Fatalf("sensor off, DLP on: watchers %q, want removable,share,sync", got)
	}
}

// One Sensor.Wants for the file source too: no file is read for a write the sensor would drop (a
// kind it does not record, or someone it does not record), and one it records is read once.
func TestNoFileIsReadForAnUnwantedWrite(t *testing.T) {
	g := newWiRig(t)
	g.apply(wiPolicy(true, []string{activity.KindProgramStart})) // file kinds not recorded
	g.only("removable").onFile(usbAt(1))
	if h := g.hashes(); len(h) != 0 {
		t.Fatalf("file read for a kind the sensor does not record: %v", h)
	}

	// Two people signed in; only user.one is recorded. The console is user.two's, so a USB write
	// names user.two (console_guess), and a sync write in user.two's profile names user.two.
	g.sess.set([]channels.Session{
		{ID: 2, SID: wiSIDOne, Account: wiAcctOne},
		{ID: 3, SID: wiSIDTwo, Account: wiAcctTwo, Console: true, Profile: `C:\Users\user.two`},
	})
	g.apply(wiPolicy(true, nil))
	g.only("removable").onFile(usbAt(2))
	owner := channels.Session{ID: 3, SID: wiSIDTwo, Account: wiAcctTwo, Profile: `C:\Users\user.two`}
	g.only("sync").onFile(channels.FileWrite{Path: `C:\Users\user.two\OneDrive\q4.xlsx`, DestClass: domain.DestSyncFolder,
		DestLabel: "OneDrive", Action: "write", Owner: &owner})
	if h := g.hashes(); len(h) != 0 {
		t.Fatalf("file read for a person the sensor does not record: %v", h)
	}

	// The control: the recorded person's write is read once.
	g.sess.set([]channels.Session{{ID: 2, SID: wiSIDOne, Account: wiAcctOne, Console: true}})
	g.apply(wiPolicy(true, nil))
	g.only("removable").onFile(usbAt(3))
	if h := g.hashes(); len(h) != 1 || h[0] != usbAt(3).Path {
		t.Fatalf("the recorded person's write: read %v, want once", h)
	}
}

// --- Before the notice ack (founder D15, build plan §12) -------------------------------------------

// File events from the real file source before the ack stay in memory only: at most 2 minutes and
// 500 events, dropped with no ack, kept on the ack. Nothing is written to the spool before the ack.
func TestFileEventsBeforeTheAckStayInMemoryOnly(t *testing.T) {
	t.Run("dropped with no ack", func(t *testing.T) {
		g := newWiRig(t)
		g.apply(wiPolicy(true, nil))
		for i := 1; i <= 3; i++ {
			g.only("removable").onFile(usbAt(i))
		}
		if f := g.stateFiles(); len(f) != 0 {
			t.Fatalf("before the ack the sensor wrote %v", f)
		}
		g.clock.Add(2*time.Minute + time.Second)
		g.apply(wiPolicy(true, nil))
		if f := g.stateFiles(); len(f) != 0 {
			t.Fatalf("no ack after 2 minutes: the sensor wrote %v", f)
		}
		if !g.sensor.AckNotice(2, 1) {
			t.Fatal("ack refused")
		}
		if got := g.flushAll(); len(got) != 0 {
			t.Fatalf("%d rows older than 2 minutes kept on a late ack", len(got))
		}
	})

	t.Run("kept on the ack, the last 2 minutes only", func(t *testing.T) {
		g := newWiRig(t)
		g.apply(wiPolicy(true, nil))
		g.only("removable").onFile(usbAt(1))
		g.clock.Add(90 * time.Second)
		g.only("removable").onFile(usbAt(2))
		g.clock.Add(45 * time.Second) // usbAt(1) is 135 s old, usbAt(2) 45 s
		if f := g.stateFiles(); len(f) != 0 {
			t.Fatalf("before the ack the sensor wrote %v", f)
		}
		if !g.sensor.AckNotice(2, 1) {
			t.Fatal("ack refused")
		}
		got := g.flushAll()
		if len(got) != 1 || got[0].Kind != activity.KindFileUSB || got[0].File == nil || got[0].File.Path != usbAt(2).Path ||
			got[0].UserSID != wiSIDOne || got[0].SessionID != 2 {
			t.Fatalf("after the ack: %+v, want only the write of the last 2 minutes", got)
		}
	})

	t.Run("at most 500", func(t *testing.T) {
		g := newWiRig(t)
		g.apply(wiPolicy(true, nil))
		w := g.only("removable")
		for i := 1; i <= 501; i++ {
			w.onFile(usbAt(i))
		}
		if f := g.stateFiles(); len(f) != 0 {
			t.Fatalf("before the ack the sensor wrote %v", f)
		}
		if !g.sensor.AckNotice(2, 1) {
			t.Fatal("ack refused")
		}
		got := g.flushAll()
		if len(got) != 500 {
			t.Fatalf("%d rows kept on the ack, want 500", len(got))
		}
		paths := map[string]bool{}
		for _, ev := range got {
			paths[ev.File.Path] = true
		}
		if paths[usbAt(1).Path] || !paths[usbAt(2).Path] || !paths[usbAt(501).Path] {
			t.Fatal("the cap must drop the oldest write first")
		}
	})
}
