//go:build linux

package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// fakeSys is a desktop session without a desktop: tools answer from scripts, every run is
// recorded. Nothing here starts a real program, talks to D-Bus, X or Wayland.
type fakeSys struct {
	mu      sync.Mutex
	env     map[string]string
	have    map[string]bool
	euid    int
	home    string
	scripts map[string]func(ctx context.Context, c Cmd) (Result, error)
	runs    []Cmd
	envAsk  []string
}

func newFakeSys() *fakeSys {
	return &fakeSys{
		env:     map[string]string{"WAYLAND_DISPLAY": "wayland-0", "XDG_SESSION_TYPE": "wayland"},
		have:    map[string]bool{zenityTool: true, notifyTool: true, xdgOpenTool: true, pkexecTool: true, gdbusTool: true},
		euid:    os.Geteuid(),
		home:    "/home/alice",
		scripts: map[string]func(context.Context, Cmd) (Result, error){},
	}
}

func (f *fakeSys) script(path string, fn func(ctx context.Context, c Cmd) (Result, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scripts[path] = fn
}

func (f *fakeSys) Run(ctx context.Context, c Cmd) (Result, error) {
	f.mu.Lock()
	c.Args = append([]string(nil), c.Args...)
	f.runs = append(f.runs, c)
	fn := f.scripts[c.Path]
	f.mu.Unlock()
	if !strings.HasPrefix(c.Path, "/") {
		return Result{}, errors.New("not an absolute path: " + c.Path)
	}
	if fn == nil {
		if c.Path == gdbusTool {
			return Result{Stdout: []byte("(false,)\n")}, nil
		}
		return Result{}, nil
	}
	return fn(ctx, c)
}

func (f *fakeSys) Have(p string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.have[p]
}

func (f *fakeSys) Getenv(k string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.envAsk = append(f.envAsk, k)
	return f.env[k]
}

func (f *fakeSys) Geteuid() int          { return f.euid }
func (f *fakeSys) Home() (string, error) { return f.home, nil }

func (f *fakeSys) ran(path string) []Cmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Cmd
	for _, c := range f.runs {
		if c.Path == path {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeSys) all() []Cmd {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Cmd(nil), f.runs...)
}

func argWith(c Cmd, prefix string) string {
	for _, a := range c.Args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix)
		}
	}
	return ""
}

// testService is the root service's socket, played by a real ipc.Server on a temporary path (run
// as this test's user: the helper is told to expect that uid, or root to test the refusal).
type testService struct {
	t    *testing.T
	srv  *ipc.Server
	path string

	mu       sync.Mutex
	got      []ipc.Message
	peers    []ipc.Peer
	nssOrder string // JSON body of the order the service answers
}

func newTestService(t *testing.T) *testService {
	t.Helper()
	dir, err := os.MkdirTemp("", "ses")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	_ = os.Chmod(dir, 0o755)
	s := &testService{t: t, path: dir + "/agent.sock", nssOrder: `{"trust":[]}`}
	s.srv = ipc.NewServer(s.path, s.handle)
	s.srv.AllowPeer = func(ipc.Peer) bool { return true }
	rec := func(peer ipc.Peer, m ipc.Message) (*ipc.Message, error) {
		s.mu.Lock()
		s.got = append(s.got, m)
		s.peers = append(s.peers, peer)
		order := s.nssOrder
		s.mu.Unlock()
		if m.Type == ipc.TypeTrustNSSGet {
			return &ipc.Message{Type: ipc.TypeTrustNSSOrder, Body: json.RawMessage(order)}, nil
		}
		return &ipc.Message{Type: ipc.TypeStatus, Body: []byte(`{"ok":true}`)}, nil
	}
	for _, typ := range []string{ipc.TypeSessionHello, ipc.TypeTrustNSSGet, ipc.TypeTrustNSSReport, ipc.TypeRBIOpenResult, ipc.TypeDLPChannelStatus} {
		s.srv.PeerHandlers[typ] = rec
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.srv.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(5 * time.Second)
	for {
		if fi, err := os.Lstat(s.path); err == nil && fi.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s
}

func (s *testService) handle(m ipc.Message) (*ipc.Message, error) {
	s.mu.Lock()
	s.got = append(s.got, m)
	s.peers = append(s.peers, ipc.Peer{UID: ^uint32(0)}) // the Windows types carry no peer
	s.mu.Unlock()
	if m.Type == ipc.TypeHealthGet {
		body, _ := json.Marshal(ipc.HealthBody{DeviceID: "dev-1", Overall: "ok"})
		return &ipc.Message{Type: ipc.TypeHealth, Body: body}, nil
	}
	return &ipc.Message{Type: ipc.TypeStatus, Body: []byte(`{"ok":true}`)}, nil
}

func (s *testService) messages(typ string) []ipc.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []ipc.Message
	for _, m := range s.got {
		if m.Type == typ {
			out = append(out, m)
		}
	}
	return out
}

func (s *testService) peerOf(typ string) (ipc.Peer, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, m := range s.got {
		if m.Type == typ && i < len(s.peers) {
			return s.peers[i], true
		}
	}
	return ipc.Peer{}, false
}

// waitFor polls cond for up to 5 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// startHelper runs a helper against s until the test ends.
func startHelper(t *testing.T, s *testService, sys *fakeSys, tweak func(*Helper)) (*Helper, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	h := &Helper{
		Sys:         sys,
		Dial:        DialSocket(s.path),
		ServerUID:   uint32(os.Geteuid()),
		Lang:        LangEN,
		Every:       time.Hour,
		Retry:       20 * time.Millisecond,
		JustifyWait: 2 * time.Second,
		Log:         log.New(&syncWriter{w: &logs}, "", 0),
	}
	if tweak != nil {
		tweak(h)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		h.Wait()
	})
	return h, &logs
}

type syncWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
