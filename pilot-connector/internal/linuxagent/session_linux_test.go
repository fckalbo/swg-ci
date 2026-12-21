//go:build linux

package linuxagent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/rbiopen"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/session"
)

// W7-LINUX L4, the service side. Parity row 12: the service serves the session helper on its
// socket (the named pipe's counterpart) and learns the sender from SO_PEERCRED. Row 15: an RBI
// open is handed to the signed-in user's helper and counts only when it says xdg-open worked
// (before: always an error, rbi_launch:unsupported_os). Trust (L3): the helper's NSS report is
// filed under the kernel's uid, so ca_ok can turn true for that user.

type hubRig struct {
	hub  *sessionHub
	srv  *ipc.Server
	path string
	uid  uint32
	now  time.Time
}

func newHubRig(t *testing.T) *hubRig {
	t.Helper()
	dir, err := os.MkdirTemp("", "hub")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_ = os.Chmod(dir, 0o755)
	g := &hubRig{hub: newSessionHub(), path: filepath.Join(dir, "agent.sock"), uid: uint32(os.Getuid()), now: time.Now()}
	g.hub.now = func() time.Time { return g.now }
	g.hub.localUIDs = func() (map[uint32]bool, error) { return map[uint32]bool{g.uid: true}, nil }
	g.hub.activeUID = func() (uint32, bool, error) { return g.uid, true, nil }
	g.hub.rbiWait = 2 * time.Second
	g.srv = ipc.NewServer(g.path, func(m ipc.Message) (*ipc.Message, error) { return nil, nil })
	g.srv.AllowPeer = func(ipc.Peer) bool { return true }
	for typ, fn := range map[string]ipc.PeerHandler{
		ipc.TypeSessionHello: g.hub.onHello, ipc.TypeTrustNSSGet: g.hub.onNSSGet,
		ipc.TypeTrustNSSReport: g.hub.onNSSReport, ipc.TypeRBIOpenResult: g.hub.onRBIResult,
	} {
		g.srv.PeerHandlers[typ] = fn
	}
	old := rbiopen.Opener
	t.Cleanup(func() { rbiopen.Opener = old })
	g.hub.attach(g.srv)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = g.srv.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if fi, err := os.Lstat(g.path); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return g
		}
		if time.Now().After(deadline) {
			t.Fatal("socket never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// helperConn is a raw session-helper connection.
type helperConn struct {
	c net.Conn
	r *bufio.Reader
}

func (g *hubRig) dial(t *testing.T) *helperConn {
	t.Helper()
	c, err := net.Dial("unix", g.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &helperConn{c: c, r: bufio.NewReader(c)}
}

func (h *helperConn) send(t *testing.T, typ string, body any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	line, _ := json.Marshal(ipc.Message{Type: typ, ID: typ, Body: raw})
	if _, err := h.c.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
}

func (h *helperConn) recv(t *testing.T) ipc.Message {
	t.Helper()
	_ = h.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := h.r.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var m ipc.Message
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func (h *helperConn) hello(t *testing.T, codes ...string) {
	t.Helper()
	h.send(t, ipc.TypeSessionHello, ipc.SessionHello{Version: 1, Status: session.StatusWindow, TrayReason: session.TrayNoHost, Codes: codes})
	if m := h.recv(t); m.Type != ipc.TypeStatus {
		t.Fatalf("hello answer %+v", m)
	}
}

func TestSessionCodesNameWhatTheDesktopCannotDo(t *testing.T) {
	g := newHubRig(t)
	d := domain.DesiredState{}
	if got := g.hub.codes(d); strings.Join(got, ",") != "session:unsupported_no_helper" {
		t.Fatalf("a signed-in user without a helper: %v", got)
	}
	h := g.dial(t)
	h.hello(t, session.CodeTrayNoHost, "session:unsupported_os", "network:unsupported_os", "made-up text")
	if got := strings.Join(g.hub.codes(d), ","); got != session.CodeTrayNoHost {
		t.Fatalf("codes %q: only the helper codes the service knows pass", got)
	}
	g.now = g.now.Add(3 * time.Minute) // no hello since: the helper is gone
	if got := strings.Join(g.hub.codes(d), ","); got != "session:unsupported_no_helper" {
		t.Fatalf("a silent helper is not alive: %q", got)
	}
	g.hub.localUIDs = func() (map[uint32]bool, error) { return nil, errors.New("logind down") }
	if got := strings.Join(g.hub.codes(d), ","); got != "session:unsupported_logind_unavailable" {
		t.Fatalf("cannot list users: %q", got)
	}
	g.hub.localUIDs = func() (map[uint32]bool, error) { return map[uint32]bool{}, nil }
	if got := g.hub.codes(d); len(got) != 0 {
		t.Fatalf("nobody signed in, nothing asked: %v", got)
	}
	d.RBILaunch = &domain.RBILaunch{ID: "l", URL: "https://kasm.example/"}
	if got := strings.Join(g.hub.codes(d), ","); got != "session:unsupported_no_graphical_session" {
		t.Fatalf("an RBI open with nobody signed in: %q", got)
	}
	if got := newSessionHub().codes(d); len(got) != 0 {
		t.Fatalf("no service, no codes: %v", got)
	}
}

func TestAckCarriesTheSessionCodesAndNoLongerRBIUnsupported(t *testing.T) {
	g := newHubRig(t)
	old := sessions
	sessions = g.hub
	t.Cleanup(func() { sessions = old })
	rec := &recPolicy{}
	desired := domain.DesiredState{RBILaunch: &domain.RBILaunch{ID: "l1", URL: "https://kasm.example/"}}
	gt := withChannelStatus(getter{rec}, func() domain.DesiredState { return desired })
	if err := gt.Get().Heartbeat(context.Background(), "tok", domain.TelemetrySummary{}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rec.hbs[0].Refused, ",")
	if strings.Contains(got, "rbi_launch:unsupported_os") || !strings.Contains(got, "session:unsupported_no_helper") {
		t.Fatalf("heartbeat refused %q", got)
	}
}

func TestRootIsNeverASessionHelper(t *testing.T) {
	g := newHubRig(t)
	for _, fn := range []ipc.PeerHandler{g.hub.onHello, g.hub.onNSSGet, g.hub.onNSSReport} {
		if _, err := fn(ipc.Peer{UID: 0}, ipc.Message{Body: []byte(`{}`)}); err == nil {
			t.Error("a root peer was served as a session helper")
		}
	}
}

func TestNSSOrderAndReportFiledUnderTheKernelsUID(t *testing.T) {
	g := newHubRig(t)
	state := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", state)
	g.hub.recordNSS = ca.RecordNSSReport // the real one: it writes trust-nss/<uid>.json
	sum := strings.Repeat("c", 64)
	g.hub.nssOrder = func() (ca.NSSOrder, error) {
		return ca.NSSOrder{Trust: []ca.NSSCA{{SHA256: sum, Nickname: "amastan-ca-cccc"}}}, nil
	}
	h := g.dial(t)
	h.send(t, ipc.TypeTrustNSSGet, nil)
	m := h.recv(t)
	var order ca.NSSOrder
	if m.Type != ipc.TypeTrustNSSOrder || json.Unmarshal(m.Body, &order) != nil || order.Trust[0].SHA256 != sum {
		t.Fatalf("order %+v", m)
	}
	// The body cannot choose the uid: whatever it says, the report is filed under the socket's.
	h.send(t, ipc.TypeTrustNSSReport, map[string]any{"uid": 0, "checked_at": "x",
		"databases": []ca.NSSDatabase{{Browser: "chrome", Path: "/home/u/.pki/nssdb", Install: true, Trusted: []string{sum}}}})
	if m := h.recv(t); m.Type != ipc.TypeStatus {
		t.Fatalf("report answer %+v", m)
	}
	raw, err := os.ReadFile(filepath.Join(state, "trust-nss", strconv.FormatUint(uint64(g.uid), 10)+".json"))
	if err != nil {
		t.Fatalf("report not filed under uid %d: %v", g.uid, err)
	}
	var stored struct {
		UID    uint32       `json:"uid"`
		Report ca.NSSReport `json:"report"`
	}
	if json.Unmarshal(raw, &stored) != nil || stored.UID != g.uid || stored.Report.Databases[0].Trusted[0] != sum {
		t.Fatalf("stored %s", raw)
	}
	if _, err := os.Stat(filepath.Join(state, "trust-nss", "0.json")); err == nil {
		t.Fatal("a uid in the body was believed")
	}
}

func TestRBIOpenGoesToTheSignedInUsersHelperAndCountsOnlyItsYes(t *testing.T) {
	g := newHubRig(t)
	h := g.dial(t)
	h.hello(t)
	answer := func(ok bool, why string) chan error {
		done := make(chan error, 1)
		go func() { done <- rbiopen.OpenHTTPS("https://kasm.example.test/#/s/1") }()
		m := h.recv(t)
		var req ipc.RBIOpen
		if m.Type != ipc.TypeRBIOpen || json.Unmarshal(m.Body, &req) != nil || req.URL != "https://kasm.example.test/#/s/1" || req.ID == "" {
			t.Fatalf("helper got %+v", m)
		}
		h.send(t, ipc.TypeRBIOpenResult, ipc.RBIOpenResult{ID: req.ID, OK: ok, Error: why})
		if r := h.recv(t); r.Type != ipc.TypeStatus {
			t.Fatalf("result answer %+v", r)
		}
		return done
	}
	if err := <-answer(true, ""); err != nil {
		t.Fatalf("the helper opened it: %v", err)
	}
	if err := <-answer(false, "xdg-open exited 4"); err == nil || !strings.Contains(err.Error(), "xdg-open exited 4") {
		t.Fatalf("the helper could not open it: %v", err)
	}
	// No answer: an error after the wait (the reconciler tries again), never "opened".
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- rbiopen.OpenHTTPS("https://kasm.example.test/x") }()
	h.recv(t)
	if err := <-done; err == nil || time.Since(start) < time.Second {
		t.Fatalf("no answer: %v after %s", err, time.Since(start))
	}
	// A result nobody waits for is refused.
	h.send(t, ipc.TypeRBIOpenResult, ipc.RBIOpenResult{ID: "nobody", OK: true})
	if m := h.recv(t); m.Type != ipc.TypeError {
		t.Fatalf("unknown id answer %+v", m)
	}
}

func TestRBIOpenWithoutAHelperOrAUserIsAnError(t *testing.T) {
	g := newHubRig(t)
	if err := rbiopen.OpenHTTPS("https://kasm.example.test/"); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("no helper: %v", err)
	}
	g.hub.activeUID = func() (uint32, bool, error) { return 0, false, nil }
	if err := rbiopen.OpenHTTPS("https://kasm.example.test/"); err == nil || !strings.Contains(err.Error(), "nobody is signed in") {
		t.Fatalf("greeter: %v", err)
	}
	g.hub.activeUID = func() (uint32, bool, error) { return 0, false, errors.New("logind down") }
	if err := rbiopen.OpenHTTPS("https://kasm.example.test/"); err == nil {
		t.Fatal("logind down")
	}
}

func TestSessionCommandIsDispatched(t *testing.T) {
	code, out := run(t, "", "session", "--help")
	if code != 0 || !strings.Contains(out, "--enrol") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	code, out = run(t, "")
	if !strings.Contains(out, "session [--status | --enrol]") {
		t.Fatalf("usage lacks the session command (exit %d):\n%s", code, out)
	}
}
