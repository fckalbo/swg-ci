package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7 AS-7 over the pipe: the real sensor, the real pipe wrapper (ipc.ServeClient, which the
// Windows server runs after it measured the client's session) and the real tray registry. Every
// SID, account and path here is synthetic.

const (
	as7SIDOne  = "S-1-5-21-1000000001-1000000002-1000000003-1105"
	as7SIDTwo  = "S-1-5-21-1000000001-1000000002-1000000003-1106"
	as7AcctOne = `EXAMPLE\user.one`
	as7AcctTwo = `EXAMPLE\user.two`
)

type as7Clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *as7Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *as7Clock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type as7Sessions struct{ list []domain.SessionUser }

func (s *as7Sessions) Interactive() []domain.SessionUser { return s.list }

type as7Poster struct {
	mu     sync.Mutex
	events []domain.ActivityEvent
}

func (p *as7Poster) PostActivityEvents(_ context.Context, _ string, b domain.ActivityBatch) (domain.ActivityAnswer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, b.Events...)
	return domain.ActivityAnswer{Accepted: len(b.Events)}, nil
}

type as7Rig struct {
	t     *testing.T
	a     *App
	trays *ipc.TrayRegistry
	clock *as7Clock
}

func newAS7Rig(t *testing.T) *as7Rig {
	t.Helper()
	a := healthApp(t)
	g := &as7Rig{t: t, a: a, trays: ipc.NewTrayRegistry(), clock: &as7Clock{now: time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC)}}
	a.sensor = activity.New(activity.Config{
		Dir:   t.TempDir(),
		Key:   func() ([]byte, error) { return []byte("0123456789abcdef0123456789abcdef"), nil },
		Now:   g.clock.Now,
		Trays: g.trays,
		Sessions: &as7Sessions{list: []domain.SessionUser{
			{SID: as7SIDOne, Account: as7AcctOne, SessionID: 2},
			{SID: as7SIDTwo, Account: as7AcctTwo, SessionID: 3},
		}},
	})
	return g
}

func as7Policy(notice int, sids ...string) json.RawMessage {
	var users []map[string]string
	for _, sid := range sids {
		acct := as7AcctOne
		if sid == as7SIDTwo {
			acct = as7AcctTwo
		}
		users = append(users, map[string]string{"sid": sid, "account": acct})
	}
	raw, _ := json.Marshal(map[string]any{
		"v": 1, "on": true, "users": users, "kinds": []string{"program_start"}, "retention_days": 30,
		"notice":     map[string]any{"version": notice, "contact": "IT desk", "lang": "fr"},
		"changed_at": "2027-01-12T08:00:00.000Z",
	})
	return raw
}

func (g *as7Rig) apply(raw json.RawMessage) {
	g.a.sensor.Apply(context.Background(), raw, true)
}

type as7Conn struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

// dial is the installed tray binary (or a second connection of it), measured in session.
func (g *as7Rig) dial(session int) *as7Conn {
	g.t.Helper()
	return g.dialAs(&ipc.ClientSession{ID: session, Tray: true})
}

// dialAs is a pipe client exactly as the server measured it.
func (g *as7Rig) dialAs(client *ipc.ClientSession) *as7Conn {
	g.t.Helper()
	srv, cli := net.Pipe()
	go ipc.ServeClient(srv, g.trays, client, g.a.handleIPC)
	g.t.Cleanup(func() { _ = cli.Close() })
	return &as7Conn{t: g.t, conn: cli, r: bufio.NewReader(cli)}
}

// tray is a tray in session: it dials and says tray.hello.
func (g *as7Rig) tray(session int) *as7Conn {
	g.t.Helper()
	c := g.dial(session)
	if got := c.call(ipc.TypeTrayHello, nil); got.Type != ipc.TypeStatus {
		g.t.Fatalf("tray.hello: %s %s", got.Type, got.Body)
	}
	return c
}

func (c *as7Conn) call(typ string, body any) ipc.Message {
	c.t.Helper()
	msg := ipc.Message{Type: typ, ID: "t"}
	if body != nil {
		switch b := body.(type) {
		case string:
			msg.Body = json.RawMessage(b)
		default:
			msg.Body, _ = json.Marshal(b)
		}
	}
	raw, _ := json.Marshal(msg)
	_ = c.conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.conn.Write(append(raw, '\n')); err != nil {
		c.t.Fatal(err)
	}
	line, err := c.r.ReadBytes('\n')
	if err != nil {
		c.t.Fatal(err)
	}
	var got ipc.Message
	if err := json.Unmarshal(line, &got); err != nil {
		c.t.Fatal(err)
	}
	return got
}

func (c *as7Conn) health() (ipc.HealthBody, []byte) {
	c.t.Helper()
	got := c.call(ipc.TypeHealthGet, nil)
	if got.Type != ipc.TypeHealth {
		c.t.Fatalf("health.get: %s %s", got.Type, got.Body)
	}
	var h ipc.HealthBody
	if err := json.Unmarshal(got.Body, &h); err != nil {
		c.t.Fatal(err)
	}
	return h, got.Body
}

func (c *as7Conn) ack(body string) ipc.Message {
	c.t.Helper()
	return c.call(ipc.TypeActivityNoticeAck, body)
}

func pending(t *testing.T, s *activity.Sensor, session int) bool {
	t.Helper()
	_, ok := s.PendingNotice(session)
	return ok
}

// AG-T12: an ack is taken only for the pipe client's own session. A body that names another
// session changes nothing for that session.
func TestAckIsTakenOnlyForThePipeClientsOwnSession(t *testing.T) {
	g := newAS7Rig(t)
	one, two := g.tray(2), g.tray(3)
	_ = two
	g.apply(as7Policy(1, as7SIDOne, as7SIDTwo))
	if !pending(t, g.a.sensor, 2) || !pending(t, g.a.sensor, 3) {
		t.Fatal("both sessions should wait for the notice")
	}
	if got := one.ack(`{"version":1,"session_id":3,"session":3}`); got.Type != ipc.TypeStatus {
		t.Fatalf("own ack refused: %s %s", got.Type, got.Body)
	}
	if pending(t, g.a.sensor, 2) {
		t.Fatal("the asking session (2) was not acked")
	}
	if !pending(t, g.a.sensor, 3) {
		t.Fatal("an ack from session 2 naming session 3 acked session 3")
	}
	if v := g.a.sensor.TrayView(3); v.Collecting {
		t.Fatalf("session 3 records without its own ack: %+v", v)
	}
}

// A wrong version, an ack with no notice pending, an ack while expired, an ack from a client whose
// session the server could not measure: each is refused with an error reply and changes nothing.
func TestAckIsRefusedWithAnErrorReply(t *testing.T) {
	g := newAS7Rig(t)
	one := g.tray(2)
	g.apply(as7Policy(2, as7SIDOne))
	for _, body := range []string{`{"version":1}`, `{"version":3}`, `{}`, `{"version":"2"}`} {
		if got := one.ack(body); got.Type != ipc.TypeError {
			t.Fatalf("ack %s answered %s", body, got.Type)
		}
	}
	if !pending(t, g.a.sensor, 2) {
		t.Fatal("a refused ack changed the session")
	}
	// No session measured (the server's lookup failed): refused.
	if reply, err := g.a.handleIPC(ipc.Message{Type: ipc.TypeActivityNoticeAck, Body: json.RawMessage(`{"version":2}`)}); err == nil && (reply == nil || reply.Type != ipc.TypeError) {
		t.Fatalf("an ack with no measured session: %+v", reply)
	}
	if !pending(t, g.a.sensor, 2) {
		t.Fatal("an ack with no measured session changed session 2")
	}
	if got := one.ack(`{"version":2}`); got.Type != ipc.TypeStatus {
		t.Fatalf("the right ack: %s %s", got.Type, got.Body)
	}
	if got := one.ack(`{"version":2}`); got.Type != ipc.TypeError {
		t.Fatalf("an ack with no notice pending answered %s", got.Type)
	}
	// Expired: the last authenticated answer is 24 hours old.
	g.apply(as7Policy(3, as7SIDOne))
	g.clock.Add(activity.DefaultAuthExpiry + time.Minute)
	g.a.sensor.Apply(context.Background(), nil, false)
	if got := one.ack(`{"version":3}`); got.Type != ipc.TypeError {
		t.Fatalf("an ack while expired answered %s", got.Type)
	}
	// No sensor wired: refused.
	g.a.sensor = nil
	if got := one.ack(`{"version":3}`); got.Type != ipc.TypeError {
		t.Fatalf("an ack with no sensor answered %s", got.Type)
	}
}

// The health block is for the asking session only: its state and its notice, never another
// session's state, SID or name. A client whose session is unknown gets no block.
func TestHealthActivityBlockIsOnlyTheAskingSession(t *testing.T) {
	g := newAS7Rig(t)
	one, two := g.tray(2), g.tray(3)
	g.apply(as7Policy(4, as7SIDTwo)) // only the person in session 3 is listed
	if got := two.ack(`{"version":4}`); got.Type != ipc.TypeStatus {
		t.Fatalf("ack: %s", got.Body)
	}
	h, raw := one.health()
	if h.Activity == nil || h.Activity.PCState != "armed" || h.Activity.Collecting || h.Activity.Notice != nil || h.Activity.NoticePending {
		t.Fatalf("session 2 (unlisted) while session 3 records: %+v (%s)", h.Activity, raw)
	}
	h, raw2 := two.health()
	if h.Activity == nil || h.Activity.PCState != "on" || !h.Activity.Collecting || h.Activity.NoticePending ||
		h.Activity.Notice == nil || h.Activity.Notice.Version != 4 || h.Activity.Notice.Lang != "fr" ||
		h.Activity.Notice.Contact != "IT desk" || h.Activity.Notice.RetentionDays != 30 {
		t.Fatalf("session 3: %+v (%s)", h.Activity, raw2)
	}
	for _, body := range [][]byte{raw, raw2} {
		for _, bad := range []string{as7SIDOne, as7SIDTwo, "S-1-5-21-", "user.one", "user.two", "EXAMPLE", `"session_id"`, `"sid"`, `"account"`} {
			if strings.Contains(string(body), bad) {
				t.Fatalf("health payload carries %q: %s", bad, body)
			}
		}
	}
	// No measured session: no activity block at all.
	if reply, err := g.a.handleIPC(ipc.Message{Type: ipc.TypeHealthGet}); err != nil || strings.Contains(string(reply.Body), `"activity"`) {
		t.Fatalf("unmeasured client: %v %s", err, reply.Body)
	}
	// Off: the block says off and nothing else.
	g.a.sensor.Apply(context.Background(), nil, true)
	if h, raw := two.health(); h.Activity == nil || h.Activity.PCState != "off" || h.Activity.Notice != nil || h.Activity.Collecting {
		t.Fatalf("off: %s", raw)
	}
}

// With the real sensor: tray closed -> no new rows for that session and the block says not
// recording; tray back in the same session -> recording resumes with no new ack (same notice).
func TestTrayClosedStopsRowsAndTrayBackResumesWithoutANewAck(t *testing.T) {
	g := newAS7Rig(t)
	s := g.a.sensor
	tray := g.tray(2)
	cli := g.dialAs(&ipc.ClientSession{ID: 2}) // a CLI status in the same session: never a tray
	g.apply(as7Policy(1, as7SIDOne))
	if got := tray.ack(`{"version":1}`); got.Type != ipc.TypeStatus {
		t.Fatalf("ack: %s", got.Body)
	}
	g.apply(as7Policy(1, as7SIDOne))
	start := func(name string) {
		s.Ingest(activity.Raw{Kind: activity.KindProgramStart, At: g.clock.Now(), SessionID: 2, UserSID: as7SIDOne,
			Program: &domain.ActivityProgram{Name: name, Path: `C:\Example\` + name, SHA256: "00" + name, HashStatus: "ok", Signature: "embedded"}})
	}
	start("before.exe")

	_ = tray.conn.Close()
	waitUntil(t, "the session reads not alive once its tray closed", func() bool { return !g.trays.Alive(2) })
	start("closed.exe") // before the next tick: dropped at once
	if h, raw := cli.health(); h.Activity == nil || h.Activity.Collecting {
		t.Fatalf("tray closed, the block still says recording: %s", raw)
	}
	g.apply(as7Policy(1, as7SIDOne))
	start("closed-after-tick.exe")

	back := g.tray(2)
	if h, raw := back.health(); h.Activity == nil || !h.Activity.Collecting || h.Activity.NoticePending {
		t.Fatalf("tray back, same notice: %s", raw)
	}
	start("after.exe")
	g.apply(as7Policy(1, as7SIDOne))

	g.clock.Add(11 * time.Minute)
	p := &as7Poster{}
	for i := 0; i < 5; i++ {
		if err := s.Flush(context.Background(), p, "tok"); err != nil {
			t.Fatal(err)
		}
		g.clock.Add(11 * time.Second)
	}
	var names []string
	for _, ev := range p.events {
		names = append(names, ev.Program.Name)
	}
	if strings.Join(names, ",") != "before.exe,after.exe" && strings.Join(names, ",") != "after.exe,before.exe" {
		t.Fatalf("rows %v: only the ones from while the tray ran", names)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A30: the tray learns over the pipe which session channels the DLP policy has on. Before an
// authenticated answer, every channel reads off.
func TestDLPChannelFlagsForTheTray(t *testing.T) {
	on := domain.DLPPolicy{Visibility: true}
	for _, tc := range []struct {
		name      string
		p         domain.DLPPolicy
		admitted  bool
		clip, prt bool
	}{
		{"no authenticated answer yet", on, false, false, false},
		{"visibility off", domain.DLPPolicy{Visibility: false}, true, false, false},
		{"on, no channel map", on, true, true, true},
		{"clipboard off", domain.DLPPolicy{Visibility: true, Channels: map[string]string{"clipboard": "off", "print": "audit"}}, true, false, true},
		{"print off", domain.DLPPolicy{Visibility: true, Channels: map[string]string{"print": "off"}}, true, true, false},
	} {
		got := dlpChannelsFor(tc.p, tc.admitted)
		if got == nil || got.Clipboard != tc.clip || got.Print != tc.prt {
			t.Fatalf("%s: %+v", tc.name, got)
		}
	}
	// health.get always carries the flags (off with no reconciler).
	g := newAS7Rig(t)
	h, _ := g.dial(2).health()
	if h.DLPChannels == nil || h.DLPChannels.Clipboard || h.DLPChannels.Print {
		t.Fatalf("no reconciler: %+v", h.DLPChannels)
	}
}

// CTO ruling (point 1): only the installed tray binary acknowledges the notice. A client in the
// same session whose image is another path, or cannot be read, is a CLI client: its ack is refused
// with an error reply and changes nothing, and its tray.hello makes nobody alive.
func TestAckIsRefusedForAClientThatIsNotTheInstalledTray(t *testing.T) {
	g := newAS7Rig(t)
	g.tray(2) // the real tray runs in session 2
	g.apply(as7Policy(1, as7SIDOne))
	procs := as7Procs{
		7: `C:\Users\user.one\Downloads\SWG-Agent.exe`, // a copy outside the install folder
		8: `C:\Program Files\Amastan\Agent\SWG-Agent-CLI.exe`,
		// 9: the image cannot be read
	}
	for _, pid := range []uint32{7, 8, 9} {
		c := g.dialAs(ipc.MeasureClient(pid, procs, as7InstalledTray))
		if got := c.call(ipc.TypeTrayHello, nil); got.Type != ipc.TypeError {
			t.Fatalf("pid %d: tray.hello answered %s", pid, got.Type)
		}
		if got := c.ack(`{"version":1}`); got.Type != ipc.TypeError {
			t.Fatalf("pid %d: ack answered %s %s", pid, got.Type, got.Body)
		}
		if !pending(t, g.a.sensor, 2) {
			t.Fatalf("pid %d: a non-tray client acknowledged session 2's notice", pid)
		}
	}
	// The installed tray, measured the same way, is taken.
	c := g.dialAs(ipc.MeasureClient(6, procs, as7InstalledTray))
	if got := c.ack(`{"version":1}`); got.Type != ipc.TypeStatus {
		t.Fatalf("the installed tray's ack: %s %s", got.Type, got.Body)
	}
	if pending(t, g.a.sensor, 2) {
		t.Fatal("the installed tray's ack was not taken")
	}
}

const as7InstalledTray = `C:\Program Files\Amastan\Agent\SWG-Agent.exe` // synthetic install folder

// as7Procs: every pid is in session 2; the map is its image (missing: unreadable). pid 6 is the
// installed tray.
type as7Procs map[uint32]string

func (p as7Procs) SessionOf(uint32) (int, error) { return 2, nil }

func (p as7Procs) ImageOf(pid uint32) (string, error) {
	if pid == 6 {
		return as7InstalledTray, nil
	}
	if img, ok := p[pid]; ok {
		return img, nil
	}
	return "", errors.New("access denied")
}
