//go:build linux

package channels

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7-LINUX L5 item 3: the clipboard, X11 only, in the session helper. On Wayland the channel says
// unsupported_wayland and never on. Log-only: Enforce changes nothing.

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestClipboardDisplayDetection(t *testing.T) {
	for _, c := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0", "XDG_SESSION_TYPE": "wayland"}, "unsupported_wayland"},
		{map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"}, "unsupported_wayland"}, // Xwayland: still Wayland
		{map[string]string{"XDG_SESSION_TYPE": "wayland", "DISPLAY": ":0"}, "unsupported_wayland"},
		{map[string]string{}, "unsupported_no_display"},
		{map[string]string{"XDG_SESSION_TYPE": "tty"}, "unsupported_no_display"},
		{map[string]string{"DISPLAY": "localhost:10.0"}, "unsupported_remote_display"},
		{map[string]string{"DISPLAY": "pc2:0"}, "unsupported_remote_display"},
		{map[string]string{"DISPLAY": ":0", "XDG_SESSION_TYPE": "x11"}, ""},
		{map[string]string{"DISPLAY": ":1.0"}, ""},
		{map[string]string{"DISPLAY": "unix:0"}, ""},
	} {
		if got := clipboardDisplay(envOf(c.env)); got != c.want {
			t.Errorf("%v: %q, want %q", c.env, got, c.want)
		}
	}
}

type fakeSource struct {
	copies chan [3]any // text, size, ok
	closed bool
}

func (s *fakeSource) Next(ctx context.Context, max int) (string, int64, bool, error) {
	select {
	case <-ctx.Done():
		return "", 0, false, ctx.Err()
	case c, open := <-s.copies:
		if !open {
			return "", 0, false, errors.New("display connection lost")
		}
		return c[0].(string), c[1].(int64), c[2].(bool), nil
	}
}

func (s *fakeSource) Close() error { s.closed = true; return nil }

type statusRec struct {
	mu sync.Mutex
	s  []string
}

func (r *statusRec) add(s string) { r.mu.Lock(); r.s = append(r.s, s); r.mu.Unlock() }
func (r *statusRec) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.s...)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestClipboardOnWaylandIsUnsupportedNeverOn(t *testing.T) {
	rec := &statusRec{}
	opened := false
	w := NewClipboardWatcher(func(dlp.Event) { t.Error("an event on Wayland") }, false)
	w.getenv = envOf(map[string]string{"WAYLAND_DISPLAY": "wayland-0", "DISPLAY": ":0"})
	w.open = func(func(string) string) (ClipboardSource, error) { opened = true; return nil, errors.New("x") }
	w.OnStatus = rec.add
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	waitFor(t, "status", func() bool { return len(rec.all()) > 0 })
	cancel()
	<-done
	if got := rec.all(); len(got) != 1 || got[0] != "unsupported_wayland" || opened {
		t.Fatalf("statuses %v, display opened %v", got, opened)
	}
}

func TestClipboardX11CopyIsTheWindowsEventWithoutTheText(t *testing.T) {
	rec := &statusRec{}
	var mu sync.Mutex
	var evs []dlp.Event
	src := &fakeSource{copies: make(chan [3]any, 4)}
	w := NewClipboardWatcher(func(ev dlp.Event) { mu.Lock(); evs = append(evs, ev); mu.Unlock() }, true) // Enforce: ignored
	w.getenv = envOf(map[string]string{"DISPLAY": ":0", "XDG_SESSION_TYPE": "x11"})
	w.open = func(func(string) string) (ClipboardSource, error) { return src, nil }
	w.user = func() string { return "alice" }
	w.OnStatus = rec.add
	w.retry = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)

	secret := "card 4111111111111111 for the trip"
	src.copies <- [3]any{"", int64(0), false}          // an image: skipped
	src.copies <- [3]any{secret, int64(200_000), true} // 64 KiB scanned of a large copy
	waitFor(t, "event", func() bool { mu.Lock(); defer mu.Unlock(); return len(evs) == 1 })
	mu.Lock()
	ev := evs[0]
	mu.Unlock()
	if ev.Path != "clipboard://text" || ev.FileName != "clipboard.txt" || ev.DestClass != domain.DestClipboard ||
		ev.DestLabel != "clipboard" || ev.Action != "copy" || ev.FileSize != 200_000 || ev.LocalUser != "alice" ||
		ev.ContentHit != "pci_pan" || ev.Label != "Confidential" || !strings.HasPrefix(ev.CorrelationID, "ep-") {
		t.Fatalf("event %+v", ev)
	}
	raw, _ := json.Marshal(ev)
	if bytes.Contains(raw, []byte("4111111111111111")) || bytes.Contains(raw, []byte("trip")) {
		t.Fatal("the clipboard text left the helper in the event")
	}
	if got := rec.all(); len(got) != 1 || got[0] != StatusOn {
		t.Fatalf("statuses %v", got)
	}
	close(src.copies) // the display went away
	waitFor(t, "lost status", func() bool { s := rec.all(); return len(s) == 2 && s[1] == "error_x11_lost" })
	if !src.closed {
		t.Fatal("source not closed")
	}
}

func TestClipboardOpenFailuresAreNotOn(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{errors.New("connection refused"), "error_x11_connect"},
		{&clipboardStatusError{"unsupported_no_xfixes", errors.New("no XFIXES")}, "unsupported_no_xfixes"},
	} {
		rec := &statusRec{}
		w := NewClipboardWatcher(nil, false)
		w.getenv = envOf(map[string]string{"DISPLAY": ":0"})
		w.open = func(func(string) string) (ClipboardSource, error) { return nil, c.err }
		w.OnStatus = rec.add
		w.retry = time.Hour
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { w.Run(ctx); close(done) }()
		waitFor(t, "status", func() bool { return len(rec.all()) > 0 })
		cancel()
		<-done
		if got := rec.all(); got[0] != c.want {
			t.Errorf("%v: status %v", c.err, got)
		}
	}
}

type recCaller struct {
	mu   sync.Mutex
	msgs []ipc.Message
}

func (c *recCaller) Call(m ipc.Message) error {
	c.mu.Lock()
	c.msgs = append(c.msgs, m)
	c.mu.Unlock()
	return nil
}
func (c *recCaller) all() []ipc.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ipc.Message(nil), c.msgs...)
}

func TestRunSessionClipboardSendsTheStatusAndTheEvents(t *testing.T) {
	oldEnv, oldOpen := sessionGetenv, sessionOpen
	t.Cleanup(func() { sessionGetenv, sessionOpen = oldEnv, oldOpen })

	// Wayland: one status message, nothing else.
	sessionGetenv = envOf(map[string]string{"WAYLAND_DISPLAY": "wayland-0"})
	c := &recCaller{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RunSessionClipboard(ctx, c); close(done) }()
	waitFor(t, "status message", func() bool { return len(c.all()) > 0 })
	cancel()
	<-done
	m := c.all()[0]
	var st ipc.DLPChannelStatus
	if m.Type != "dlp.channel.status" || json.Unmarshal(m.Body, &st) != nil ||
		st.Channel != "dlp_clipboard" || st.Status != "unsupported_wayland" {
		t.Fatalf("message %s %s", m.Type, m.Body)
	}

	// X11: "on", then each copy as the Windows tray's dlp.event.
	sessionGetenv = envOf(map[string]string{"DISPLAY": ":0"})
	src := &fakeSource{copies: make(chan [3]any, 1)}
	sessionOpen = func(func(string) string) (ClipboardSource, error) { return src, nil }
	c = &recCaller{}
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { RunSessionClipboard(ctx, c); close(done) }()
	src.copies <- [3]any{"hello", int64(5), true}
	waitFor(t, "event message", func() bool { return len(c.all()) >= 2 })
	cancel()
	<-done
	msgs := c.all()
	if msgs[0].Type != "dlp.channel.status" || !bytes.Contains(msgs[0].Body, []byte(`"on"`)) {
		t.Fatalf("first message %s %s", msgs[0].Type, msgs[0].Body)
	}
	var ev dlp.Event
	if msgs[1].Type != ipc.TypeDLPEvent || json.Unmarshal(msgs[1].Body, &ev) != nil || ev.DestClass != "clipboard" || ev.FileSize != 5 {
		t.Fatalf("second message %s %s", msgs[1].Type, msgs[1].Body)
	}
	if bytes.Contains(msgs[1].Body, []byte("hello")) {
		t.Fatal("the text was sent to the service")
	}
}

// --- the X11 reader against a fake X server ---

const (
	fakeRoot     = 0x123
	atomCLIP     = 100
	atomUTF8     = 101
	atomProp     = 102
	atomINCR     = 103
	fakeXFixes   = 140
	fakeXFEvent  = 87
	fakeIDBase   = 0x00400000
	fakeIDMask   = 0x001FFFFF
	fakeOurWinID = fakeIDBase | 1
)

type fakeX struct {
	t       *testing.T
	conn    net.Conn
	wmu     sync.Mutex
	mu      sync.Mutex
	ops     []byte
	cookie  []byte
	authNm  string
	xfixes  bool
	mode    string // text | none | incr | silent
	text    string
	ready   chan struct{}
	seq     uint16
	selWin  uint32
	gotConv bool
}

func (f *fakeX) write(b []byte) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	_, _ = f.conn.Write(b)
}

func (f *fakeX) reply(extra []byte, b1 byte, fill func(p []byte)) {
	p := make([]byte, 32+len(extra))
	p[0], p[1] = 1, b1
	binary.LittleEndian.PutUint16(p[2:], f.seq)
	binary.LittleEndian.PutUint32(p[4:], uint32(len(extra)/4))
	if fill != nil {
		fill(p)
	}
	copy(p[32:], extra)
	f.write(p)
}

func (f *fakeX) copyEvent(owner uint32) {
	p := make([]byte, 32)
	p[0] = fakeXFEvent
	binary.LittleEndian.PutUint32(p[4:], f.selWin)
	binary.LittleEndian.PutUint32(p[8:], owner)
	binary.LittleEndian.PutUint32(p[12:], atomCLIP)
	f.write(p)
}

func (f *fakeX) serve() {
	r := f.conn
	head := make([]byte, 12)
	if _, err := io.ReadFull(r, head); err != nil {
		return
	}
	nl, dl := int(binary.LittleEndian.Uint16(head[6:])), int(binary.LittleEndian.Uint16(head[8:]))
	rest := make([]byte, nl+pad4(nl)+dl+pad4(dl))
	if _, err := io.ReadFull(r, rest); err != nil {
		return
	}
	f.mu.Lock()
	f.authNm, f.cookie = string(rest[:nl]), append([]byte(nil), rest[nl+pad4(nl):nl+pad4(nl)+dl]...)
	f.mu.Unlock()
	// setup reply: vendor "fake", one format, one screen
	data := make([]byte, 32)
	binary.LittleEndian.PutUint32(data[4:], fakeIDBase)
	binary.LittleEndian.PutUint32(data[8:], fakeIDMask)
	binary.LittleEndian.PutUint16(data[16:], 4)
	binary.LittleEndian.PutUint16(data[18:], 0xffff)
	data[20], data[21] = 1, 1
	data = append(data, "fake"...)
	data = append(data, make([]byte, 8)...) // a format
	screen := make([]byte, 40)
	binary.LittleEndian.PutUint32(screen, fakeRoot)
	data = append(data, screen...)
	h := []byte{1, 0, 11, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(h[6:], uint16(len(data)/4))
	f.write(append(h, data...))

	for {
		rh := make([]byte, 4)
		if _, err := io.ReadFull(r, rh); err != nil {
			return
		}
		body := make([]byte, int(binary.LittleEndian.Uint16(rh[2:]))*4-4)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		f.seq++
		f.mu.Lock()
		f.ops = append(f.ops, rh[0])
		mode, text, xf := f.mode, f.text, f.xfixes
		f.mu.Unlock()
		switch rh[0] {
		case x11OpInternAtom:
			n := int(binary.LittleEndian.Uint16(body))
			atoms := map[string]uint32{"CLIPBOARD": atomCLIP, "UTF8_STRING": atomUTF8, "AMASTAN_DLP_CLIP": atomProp, "INCR": atomINCR}
			a := atoms[string(body[4:4+n])]
			f.reply(nil, 0, func(p []byte) { binary.LittleEndian.PutUint32(p[8:], a) })
		case x11OpQueryExtension:
			f.reply(nil, 0, func(p []byte) {
				if xf {
					p[8], p[9], p[10] = 1, fakeXFixes, fakeXFEvent
				}
			})
		case fakeXFixes:
			switch rh[1] {
			case xfixesQueryVersion:
				f.reply(nil, 0, func(p []byte) { binary.LittleEndian.PutUint32(p[8:], 5) })
			case xfixesSelectSelectionInput:
				f.selWin = binary.LittleEndian.Uint32(body)
				close(f.ready)
			}
		case x11OpConvertSelection:
			f.mu.Lock()
			f.gotConv = true
			f.mu.Unlock()
			if mode == "silent" {
				continue
			}
			p := make([]byte, 32)
			p[0] = x11EventSelectionNotify
			binary.LittleEndian.PutUint32(p[8:], binary.LittleEndian.Uint32(body))
			binary.LittleEndian.PutUint32(p[12:], atomCLIP)
			binary.LittleEndian.PutUint32(p[16:], atomUTF8)
			if mode != "none" {
				binary.LittleEndian.PutUint32(p[20:], binary.LittleEndian.Uint32(body[12:]))
			}
			f.write(p)
		case x11OpGetProperty:
			if mode == "incr" {
				v := make([]byte, 4)
				binary.LittleEndian.PutUint32(v, 500_000)
				f.reply(v, 32, func(p []byte) {
					binary.LittleEndian.PutUint32(p[8:], atomINCR)
					binary.LittleEndian.PutUint32(p[16:], 1)
				})
				continue
			}
			max := int(binary.LittleEndian.Uint32(body[16:])) * 4
			val := text
			after := 0
			if len(val) > max {
				after, val = len(val)-max, val[:max]
			}
			v := append([]byte(val), make([]byte, pad4(len(val)))...)
			f.reply(v, 8, func(p []byte) {
				binary.LittleEndian.PutUint32(p[8:], atomUTF8)
				binary.LittleEndian.PutUint32(p[12:], uint32(after))
				binary.LittleEndian.PutUint32(p[16:], uint32(len(val)))
			})
		}
	}
}

func socketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "x11")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := mk(fds[0]), mk(fds[1])
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func xauthEntry(family uint16, addr, num, name string, data []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, family)
	for _, f := range [][]byte{[]byte(addr), []byte(num), []byte(name), data} {
		_ = binary.Write(&b, binary.BigEndian, uint16(len(f)))
		b.Write(f)
	}
	return b.Bytes()
}

func startFakeX(t *testing.T, xfixes bool) (*fakeX, func(string) string) {
	t.Helper()
	client, server := socketPair(t)
	f := &fakeX{t: t, conn: server, xfixes: xfixes, mode: "text", ready: make(chan struct{})}
	go f.serve()
	oldDial, oldHost := dialX11, x11Hostname
	dialX11 = func(n int) (net.Conn, error) {
		if n != 7 {
			return nil, errors.New("wrong display")
		}
		return client, nil
	}
	x11Hostname = func() (string, error) { return "pc1", nil }
	t.Cleanup(func() { dialX11, x11Hostname = oldDial, oldHost })
	xa := filepath.Join(t.TempDir(), "Xauthority")
	var file []byte
	file = append(file, xauthEntry(256, "pc1", "0", "MIT-MAGIC-COOKIE-1", []byte("cookie-for-display-0"))...)
	file = append(file, xauthEntry(256, "other", "7", "MIT-MAGIC-COOKIE-1", []byte("cookie-of-another-host"))...)
	file = append(file, xauthEntry(256, "pc1", "7", "XDM-AUTHORIZATION-1", []byte("not-a-cookie"))...)
	file = append(file, xauthEntry(256, "pc1", "7", "MIT-MAGIC-COOKIE-1", []byte("the-right-cookie"))...)
	if err := os.WriteFile(xa, file, 0o600); err != nil {
		t.Fatal(err)
	}
	return f, envOf(map[string]string{"DISPLAY": ":7", "XAUTHORITY": xa})
}

func TestX11ReaderFollowsTheClipboardOwnerAndOnlyReads(t *testing.T) {
	f, env := startFakeX(t, true)
	src, err := openX11Clipboard(env)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	<-f.ready
	f.mu.Lock()
	authOK := f.authNm == "MIT-MAGIC-COOKIE-1" && bytes.Equal(f.cookie, []byte("the-right-cookie"))
	f.mu.Unlock()
	if !authOK {
		t.Fatal("the display's own cookie was not the one sent")
	}
	if f.selWin != fakeOurWinID {
		t.Fatalf("selection input on window %#x", f.selWin)
	}
	ctx := context.Background()
	next := func() (string, int64, bool, error) {
		type res struct {
			s  string
			n  int64
			ok bool
			e  error
		}
		ch := make(chan res, 1)
		go func() { s, n, ok, e := src.Next(ctx, 16); ch <- res{s, n, ok, e} }()
		select {
		case r := <-ch:
			return r.s, r.n, r.ok, r.e
		case <-time.After(10 * time.Second):
			t.Fatal("Next did not return")
		}
		return "", 0, false, nil
	}

	full := "AKIAABCDEFGHIJKLMNOP and more text after the limit"
	f.mu.Lock()
	f.text = full
	f.mu.Unlock()
	f.copyEvent(0) // the owner left: nothing to read
	f.copyEvent(0x00800001)
	text, size, ok, err := next()
	if err != nil || !ok || text != "AKIAABCDEFGHIJKL" || size != int64(len(full)) {
		t.Fatalf("Next %q %d %v %v", text, size, ok, err)
	}

	f.mu.Lock()
	f.mode = "none"
	f.mu.Unlock()
	f.copyEvent(0x00800001)
	if _, _, ok, err := next(); ok || err != nil {
		t.Fatalf("not text: ok %v err %v", ok, err)
	}

	f.mu.Lock()
	f.mode = "incr"
	f.mu.Unlock()
	f.copyEvent(0x00800002)
	if text, size, ok, err := next(); text != "" || size != 500_000 || !ok || err != nil {
		t.Fatalf("INCR: %q %d %v %v", text, size, ok, err)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	for _, op := range f.ops {
		switch op {
		case 22: // SetSelectionOwner: taking (or clearing) the clipboard
			t.Fatal("the reader took the clipboard (SetSelectionOwner)")
		case 18, 25: // ChangeProperty, SendEvent: it never writes to another client
			t.Fatalf("the reader sent request %d", op)
		}
	}
}

func TestX11ReaderSkipsAnOwnerThatNeverAnswers(t *testing.T) {
	f, env := startFakeX(t, true)
	src, err := openX11Clipboard(env)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	<-f.ready
	f.mu.Lock()
	f.mode = "silent"
	f.mu.Unlock()
	f.copyEvent(0x00800009)
	start := time.Now()
	_, _, ok, err := src.Next(context.Background(), 64)
	if ok || err != nil || time.Since(start) > 10*time.Second {
		t.Fatalf("silent owner: ok %v err %v after %v", ok, err, time.Since(start))
	}
}

func TestX11ReaderStopsWithItsContext(t *testing.T) {
	f, env := startFakeX(t, true)
	src, err := openX11Clipboard(env)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	<-f.ready
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	if _, _, _, err := src.Next(ctx, 64); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestX11WithoutXFixesIsUnsupported(t *testing.T) {
	_, env := startFakeX(t, false)
	_, err := openX11Clipboard(env)
	var se *clipboardStatusError
	if !errors.As(err, &se) || se.status != "unsupported_no_xfixes" {
		t.Fatalf("err %v", err)
	}
}

func TestXauthorityFallsBackToAWildcardEntryAndReadsNothingElse(t *testing.T) {
	p := filepath.Join(t.TempDir(), "xa")
	file := xauthEntry(65535, "", "", "MIT-MAGIC-COOKIE-1", []byte("wild"))
	file = append(file, xauthEntry(256, "pc1", "3", "MIT-MAGIC-COOKIE-1", []byte("three"))...)
	_ = os.WriteFile(p, file, 0o600)
	if c := xauthCookie(p, 3, "pc1"); string(c) != "three" {
		t.Error("the host's own entry wins")
	}
	if c := xauthCookie(p, 4, "pc1"); string(c) != "wild" {
		t.Error("a wildcard entry is used when no entry is for this host")
	}
	_ = os.WriteFile(p, file[:7], 0o600)
	if c := xauthCookie(p, 3, "pc1"); c != nil {
		t.Error("a truncated file gives a cookie")
	}
	if c := xauthCookie(filepath.Join(t.TempDir(), "none"), 0, "pc1"); c != nil {
		t.Error("no file, yet a cookie")
	}
}
