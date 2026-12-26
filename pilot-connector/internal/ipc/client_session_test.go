package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// W7 AS-7: the tray-alive signal and the client-session lookup. The server measures the pipe
// client (Windows: GetNamedPipeClientProcessId, then ProcessIdToSessionId and
// QueryFullProcessImageName through MeasureClient); here the measured client is given to
// ServeClient, as server_windows.go does after its lookup. A session's tray is alive while a
// connection from that session, whose image is the installed tray binary and that said
// tray.hello, is open (CTO ruling W7 AS-5/AS-7 questions, point 1).

type pipeEnd struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

// openClient starts ServeClient for the installed tray measured in session (known false: the
// lookup failed) and returns the client end.
func openClient(t *testing.T, trays *TrayRegistry, session int, known bool, h Handler) *pipeEnd {
	t.Helper()
	var c *ClientSession
	if known {
		c = &ClientSession{ID: session, Tray: true}
	}
	return openMeasured(t, trays, c, h)
}

// openMeasured starts ServeClient for a client exactly as the server measured it (nil: unknown).
func openMeasured(t *testing.T, trays *TrayRegistry, c *ClientSession, h Handler) *pipeEnd {
	t.Helper()
	srv, cli := net.Pipe()
	go ServeClient(srv, trays, c, h)
	t.Cleanup(func() { _ = cli.Close() })
	return &pipeEnd{t: t, conn: cli, r: bufio.NewReader(cli)}
}

func (p *pipeEnd) call(msg Message) Message {
	p.t.Helper()
	raw, _ := json.Marshal(msg)
	_ = p.conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := p.conn.Write(append(raw, '\n')); err != nil {
		p.t.Fatal(err)
	}
	line, err := p.r.ReadBytes('\n')
	if err != nil {
		p.t.Fatal(err)
	}
	var got Message
	if err := json.Unmarshal(line, &got); err != nil {
		p.t.Fatal(err)
	}
	return got
}

func (p *pipeEnd) hello() {
	p.t.Helper()
	if got := p.call(Message{Type: TypeTrayHello, ID: "hello"}); got.Type != TypeStatus {
		p.t.Fatalf("tray.hello answered %s %s", got.Type, got.Body)
	}
}

func echo(msg Message) (*Message, error) { return &Message{Type: TypeStatus}, nil }

// eventually waits for cond: a closed connection is dropped when the server's read returns.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestTrayAliveWhileItsConnectionIsOpen(t *testing.T) {
	trays := NewTrayRegistry()
	c := openClient(t, trays, 2, true, echo)
	if trays.Alive(2) {
		t.Fatal("alive before the tray said hello")
	}
	c.hello()
	if !trays.Alive(2) {
		t.Fatal("not alive after tray.hello")
	}
	_ = c.conn.Close()
	eventually(t, "not alive once the last tray connection closed", func() bool { return !trays.Alive(2) })
}

func TestTwoTraysInOneSessionOneCloses(t *testing.T) {
	trays := NewTrayRegistry()
	a := openClient(t, trays, 2, true, echo)
	b := openClient(t, trays, 2, true, echo)
	a.hello()
	b.hello()
	b.hello() // a second hello on one connection counts once
	_ = a.conn.Close()
	time.Sleep(50 * time.Millisecond)
	if !trays.Alive(2) {
		t.Fatal("session 2 still has a tray connection open")
	}
	_ = b.conn.Close()
	eventually(t, "not alive after both closed", func() bool { return !trays.Alive(2) })
}

func TestATrayInAnotherSessionDoesNotCount(t *testing.T) {
	trays := NewTrayRegistry()
	c := openClient(t, trays, 3, true, echo)
	c.hello()
	if trays.Alive(2) || !trays.Alive(3) {
		t.Fatalf("alive(2)=%v alive(3)=%v", trays.Alive(2), trays.Alive(3))
	}
}

// A CLI or a one-shot health query never says tray.hello: it is not a tray.
func TestAConnectionWithoutHelloIsNotATray(t *testing.T) {
	trays := NewTrayRegistry()
	c := openClient(t, trays, 2, true, echo)
	c.call(Message{Type: TypeHealthGet, ID: "cli"})
	if trays.Alive(2) {
		t.Fatal("a connection that never said tray.hello made the session alive")
	}
}

// Session 0 (services) and a client whose session could not be measured are never a tray.
func TestHelloFromAnUnknownOrServiceSessionIsRefused(t *testing.T) {
	for _, tc := range []struct {
		session int
		known   bool
	}{{0, true}, {2, false}, {-1, true}} {
		trays := NewTrayRegistry()
		c := openClient(t, trays, tc.session, tc.known, echo)
		if got := c.call(Message{Type: TypeTrayHello}); got.Type != TypeError {
			t.Fatalf("session %d known=%v: hello answered %s", tc.session, tc.known, got.Type)
		}
		if trays.Alive(tc.session) || trays.Alive(2) {
			t.Fatalf("session %d known=%v counted as a tray", tc.session, tc.known)
		}
	}
}

// The handler learns the client's session from the server's measurement, never from the body.
func TestTheClientSessionComesFromTheServerNotTheBody(t *testing.T) {
	var mu sync.Mutex
	var seen []*ClientSession
	h := func(msg Message) (*Message, error) {
		mu.Lock()
		seen = append(seen, msg.Client)
		mu.Unlock()
		return &Message{Type: TypeStatus}, nil
	}
	c := openClient(t, NewTrayRegistry(), 2, true, h)
	raw := `{"type":"activity.notice.ack","id":"x","client":{"ID":3},"Client":{"ID":3},"body":{"version":1,"session_id":3}}` + "\n"
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.conn.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.r.ReadBytes('\n'); err != nil {
		t.Fatal(err)
	}
	u := openClient(t, NewTrayRegistry(), 2, false, h)
	u.call(Message{Type: TypeHealthGet})
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] == nil || seen[0].ID != 2 {
		t.Fatalf("handler saw %+v, want session 2 from the server", seen)
	}
	if seen[1] != nil {
		t.Fatalf("an unmeasured client reached the handler as session %+v", seen[1])
	}
	if b, _ := json.Marshal(Message{Type: TypeHealthGet, Client: &ClientSession{ID: 3}}); string(b) != `{"type":"health.get"}` {
		t.Fatalf("the client session must never be on the wire: %s", b)
	}
}

// Alive is called with the sensor's lock held. It takes only the registry's own lock, and the
// registry never holds that lock while a handler runs (a handler may wait for the sensor).
func TestAliveDoesNotBlockWhileTheSensorHoldsItsLock(t *testing.T) {
	trays := NewTrayRegistry()
	var sensorLock sync.Mutex // stands for the sensor's lock
	entered := make(chan struct{})
	h := func(msg Message) (*Message, error) {
		if msg.Type == TypeActivityNoticeAck {
			close(entered)
			sensorLock.Lock() // AckNotice waits for the sensor
			sensorLock.Unlock()
		}
		return &Message{Type: TypeStatus}, nil
	}
	c := openClient(t, trays, 2, true, h)
	c.hello()

	sensorLock.Lock()
	go func() {
		raw, _ := json.Marshal(Message{Type: TypeActivityNoticeAck, Body: json.RawMessage(`{"version":1}`)})
		_, _ = c.conn.Write(append(raw, '\n'))
	}()
	<-entered // a handler is now blocked on the sensor's lock
	done := make(chan bool, 1)
	go func() { done <- trays.Alive(2) }() // the sensor, holding its lock, asks
	select {
	case alive := <-done:
		if !alive {
			t.Fatal("not alive")
		}
	case <-time.After(time.Second):
		t.Fatal("Alive blocked while the sensor held its lock")
	}
	sensorLock.Unlock()
}

// A nil registry (no pipe server) has no tray anywhere.
func TestANilTrayRegistryIsNeverAlive(t *testing.T) {
	var r *TrayRegistry
	if r.Alive(2) {
		t.Fatal("alive")
	}
}

// --- The tray must be the installed tray binary (CTO ruling, point 1) -----------------------------

const installedTray = `C:\Program Files\Amastan\Agent\SWG-Agent.exe` // synthetic install folder

// fakeProcs is the server's view of client processes: their session and image (synthetic).
type fakeProcs struct {
	session map[uint32]int
	image   map[uint32]string // missing: the image cannot be read
}

func (f fakeProcs) SessionOf(pid uint32) (int, error) {
	if s, ok := f.session[pid]; ok {
		return s, nil
	}
	return 0, errors.New("no such process")
}

func (f fakeProcs) ImageOf(pid uint32) (string, error) {
	if s, ok := f.image[pid]; ok {
		return s, nil
	}
	return "", errors.New("access denied")
}

var procs = fakeProcs{
	session: map[uint32]int{100: 2, 101: 2, 102: 2, 103: 2, 104: 2, 105: 2, 106: 3},
	image: map[uint32]string{
		100: installedTray,
		101: `c:\program files\amastan\agent\swg-agent.exe`,     // same file, other case
		102: `C:\Users\user.one\Downloads\SWG-Agent.exe`,        // a copy elsewhere
		103: `C:\Program Files\Amastan\Agent\SWG-Agent-CLI.exe`, // the CLI
		105: `SWG-Agent.exe`,                                    // not a full path
		106: installedTray,
	},
}

func TestMeasureClientInstalledTrayCounts(t *testing.T) {
	for _, tc := range []struct {
		pid  uint32
		want *ClientSession
	}{
		{100, &ClientSession{ID: 2, Tray: true}},
		{101, &ClientSession{ID: 2, Tray: true}},  // case-insensitive full path
		{102, &ClientSession{ID: 2, Tray: false}}, // another path in the same session
		{103, &ClientSession{ID: 2, Tray: false}}, // the CLI
		{104, &ClientSession{ID: 2, Tray: false}}, // the image cannot be read
		{105, &ClientSession{ID: 2, Tray: false}}, // a bare file name is not the full path
		{106, &ClientSession{ID: 3, Tray: true}},
		{999, nil}, // the session cannot be read
		{0, nil},
	} {
		got := MeasureClient(tc.pid, procs, installedTray)
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Fatalf("pid %d: %+v, want %+v", tc.pid, got, tc.want)
		}
	}
	// No installed path (the service could not read its own executable): nobody is the tray.
	if got := MeasureClient(100, procs, ""); got == nil || got.Tray {
		t.Fatalf("no installed path: %+v", got)
	}
	if got := MeasureClient(104, fakeProcs{session: map[uint32]int{104: 2}, image: map[uint32]string{104: ""}}, ""); got == nil || got.Tray {
		t.Fatalf("empty image and empty install path: %+v", got)
	}
}

// Another image in the same session (a copy of the tray, the CLI, an unreadable image) is a CLI
// client: tray.hello is refused and the session does not read alive.
func TestHelloFromAnotherImageIsNotATray(t *testing.T) {
	for _, pid := range []uint32{102, 103, 104, 105} {
		trays := NewTrayRegistry()
		c := openMeasured(t, trays, MeasureClient(pid, procs, installedTray), echo)
		if got := c.call(Message{Type: TypeTrayHello}); got.Type != TypeError {
			t.Fatalf("pid %d: hello answered %s", pid, got.Type)
		}
		if trays.Alive(2) {
			t.Fatalf("pid %d made session 2 alive", pid)
		}
	}
	trays := NewTrayRegistry()
	openMeasured(t, trays, MeasureClient(100, procs, installedTray), echo).hello()
	if !trays.Alive(2) {
		t.Fatal("the installed tray is not alive")
	}
}

// The handler learns whether the client is the installed tray from the server only.
func TestTheTrayFlagComesFromTheServerNotTheBody(t *testing.T) {
	var seen *ClientSession
	h := func(msg Message) (*Message, error) { seen = msg.Client; return &Message{Type: TypeStatus}, nil }
	c := openMeasured(t, NewTrayRegistry(), MeasureClient(103, procs, installedTray), h)
	raw := `{"type":"activity.notice.ack","client":{"ID":2,"Tray":true},"Client":{"Tray":true},"body":{"version":1,"tray":true}}` + "\n"
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.conn.Write([]byte(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.r.ReadBytes('\n'); err != nil {
		t.Fatal(err)
	}
	if seen == nil || seen.Tray || seen.ID != 2 {
		t.Fatalf("handler saw %+v: the CLI must never pass as the tray", seen)
	}
}
