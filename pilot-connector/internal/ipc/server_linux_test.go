//go:build linux

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/osuser"
)

// W7-LINUX L1 item 7: on Windows the service and the tray talk over the named pipe \\.\pipe\swg-agent
// (SDDL: SYSTEM and Administrators full, Interactive Users read/write). On Linux the IPC server was
// a no-op and Dial always failed (gap probe P13). The Linux equivalent is a Unix socket
// /run/amastan-agent/agent.sock in a root-owned directory; the peer is checked with SO_PEERCRED
// (root, or a user with a local seat session: the IU group's counterpart), and only the message
// types the Windows pipe serves are passed to the service.

// sockDir is a short private directory: a socket path must fit sun_path (108 bytes).
func sockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

type recHandler struct {
	mu   sync.Mutex
	seen []string
}

func (h *recHandler) handle(msg Message) (*Message, error) {
	h.mu.Lock()
	h.seen = append(h.seen, msg.Type)
	h.mu.Unlock()
	switch msg.Type {
	case TypePing:
		return &Message{Type: TypePong}, nil
	case TypeHealthGet:
		body, _ := json.Marshal(HealthBody{DeviceID: "dev-1", Overall: "ok"})
		return &Message{Type: TypeHealth, Body: body}, nil
	}
	return &Message{Type: TypeStatus, Body: []byte(`{"ok":true}`)}, nil
}

func (h *recHandler) types() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.seen...)
}

// startServer runs s until the test ends and waits for the socket.
func startServer(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("server did not stop")
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if fi, err := os.Lstat(s.PipeName); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("server stopped before listening: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("socket never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// rawConn dials the socket and returns a line reader and writer.
func rawConn(t *testing.T, path string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c, bufio.NewReader(c)
}

func send(t *testing.T, c net.Conn, m Message) {
	t.Helper()
	raw, _ := json.Marshal(m)
	if _, err := c.Write(append(raw, '\n')); err != nil {
		t.Fatal(err)
	}
}

func recv(t *testing.T, r *bufio.Reader) Message {
	t.Helper()
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var m Message
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatalf("frame %q: %v", line, err)
	}
	return m
}

func me() Peer { return Peer{UID: uint32(os.Getuid())} }

func TestLinuxDefaultSocketPathIsUnderRun(t *testing.T) {
	s := NewServer(DefaultPipeName, nil)
	if s.PipeName != "/run/amastan-agent/agent.sock" || DefaultSocketPath != "/run/amastan-agent/agent.sock" {
		t.Fatalf("socket path %q", s.PipeName)
	}
}

func TestLinuxSocketServesHealthToAnAllowedPeer(t *testing.T) {
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(p Peer) bool { return p.UID == me().UID }
	startServer(t, s)

	c, err := Dial(context.Background(), s.PipeName)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	got := make(chan HealthBody, 1)
	c.OnNotify = func(m Message) {
		if m.Type == TypeHealth {
			var hb HealthBody
			_ = json.Unmarshal(m.Body, &hb)
			got <- hb
		}
	}
	if err := c.GetHealth(); err != nil {
		t.Fatal(err)
	}
	select {
	case hb := <-got:
		if hb.DeviceID != "dev-1" {
			t.Fatalf("health=%+v", hb)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no health reply over the socket")
	}
}

func TestLinuxSocketPeerComesFromSO_PEERCRED(t *testing.T) {
	var mu sync.Mutex
	var seen []Peer
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), (&recHandler{}).handle)
	s.AllowPeer = func(p Peer) bool { mu.Lock(); seen = append(seen, p); mu.Unlock(); return true }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	send(t, c, Message{Type: TypePing, ID: "1"})
	if m := recv(t, r); m.Type != TypePong {
		t.Fatalf("reply %+v", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0].UID != uint32(os.Getuid()) || seen[0].GID != uint32(os.Getgid()) || seen[0].PID != int32(os.Getpid()) {
		t.Fatalf("peer %+v, want uid %d gid %d pid %d from the kernel", seen, os.Getuid(), os.Getgid(), os.Getpid())
	}
}

func TestLinuxSocketClosesOnAPeerNotAllowed(t *testing.T) {
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(Peer) bool { return false }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	send(t, c, Message{Type: TypeHealthGet, ID: "1"})
	m := recv(t, r)
	if m.Type != TypeError || !strings.Contains(string(m.Body), "not allowed") {
		t.Fatalf("a refused peer gets one error frame, got %+v", m)
	}
	if _, err := r.ReadBytes('\n'); err == nil {
		t.Fatal("the connection of a refused peer must be closed")
	}
	if len(h.types()) != 0 {
		t.Fatalf("the service saw a refused peer's message: %v", h.types())
	}
}

// The Windows pipe passes these to the service (app.go handleIPC). Anything else, including the
// service-to-tray types, is answered with an error and never reaches the service.
func TestLinuxSocketPassesOnlyTheWindowsPipeTypes(t *testing.T) {
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(Peer) bool { return true }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	for _, typ := range []string{TypeProxyApplyUser, TypeDLPJustifyReq, "shell.exec", "enroll", ""} {
		send(t, c, Message{Type: typ, ID: "x"})
		m := recv(t, r)
		if m.Type != TypeError || !strings.Contains(string(m.Body), "not allowed") {
			t.Fatalf("type %q: want an error frame, got %+v", typ, m)
		}
	}
	for _, typ := range []string{TypePing, TypeHealthGet, TypeSoftwareGet, TypeSoftwareInstall, TypeSoftwareJobGet,
		TypeDLPEvent, TypeDLPInlineReq, TypeDLPJustifyResp} {
		send(t, c, Message{Type: typ, ID: "y", Body: json.RawMessage(`{}`)})
		if m := recv(t, r); m.Type == TypeError && strings.Contains(string(m.Body), "not allowed") {
			t.Fatalf("type %q is served on the Windows pipe and must reach the service", typ)
		}
	}
	got := strings.Join(h.types(), ",")
	if strings.Contains(got, TypeProxyApplyUser) || strings.Contains(got, "shell.exec") || strings.Contains(got, "enroll") {
		t.Fatalf("a type the pipe does not serve reached the service: %s", got)
	}
}

func TestLinuxSocketDropsAnOversizedFrame(t *testing.T) {
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(Peer) bool { return true }
	s.MaxFrame = 1024
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	big := `{"type":"dlp.event","body":{"path":"` + strings.Repeat("a", 4096) + `"}}` + "\n"
	_, _ = c.Write([]byte(big))
	if _, err := r.ReadBytes('\n'); err == nil {
		// an error frame is fine; the connection must still close after it
		if _, err := r.ReadBytes('\n'); err == nil {
			t.Fatal("a frame over the limit must close the connection")
		}
	}
	if len(h.types()) != 0 {
		t.Fatalf("an oversized frame reached the service: %v", h.types())
	}
}

func TestLinuxSocketIsReplacedOnlyWhenItIsAStaleSocket(t *testing.T) {
	dir := sockDir(t)
	path := filepath.Join(dir, "agent.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := NewServer(path, (&recHandler{}).handle)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Run(ctx); err == nil {
		t.Fatal("a regular file at the socket path must not be deleted: Run must refuse")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "not a socket" {
		t.Fatal("the file at the socket path was changed")
	}

	_ = os.Remove(path)
	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close() // leaves the socket file behind, as a crashed service does
	s2 := NewServer(path, (&recHandler{}).handle)
	s2.AllowPeer = func(Peer) bool { return true }
	startServer(t, s2)
	// startServer saw the stale file; the server's own socket is the one that answers.
	var c net.Conn
	for deadline := time.Now().Add(5 * time.Second); ; {
		if c, err = net.Dial("unix", path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stale socket was not replaced: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	send(t, c, Message{Type: TypePing})
	if m := recv(t, r); m.Type != TypePong {
		t.Fatalf("after a stale socket: %+v", m)
	}
}

func TestLinuxSocketRefusesADirectoryOthersCanWrite(t *testing.T) {
	dir := sockDir(t)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	s := NewServer(filepath.Join(dir, "agent.sock"), (&recHandler{}).handle)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.Run(ctx); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("a socket directory others can write must be refused, got %v", err)
	}
}

func TestLinuxSocketFileIsConnectableByUsersTheCheckIsThePeer(t *testing.T) {
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), (&recHandler{}).handle)
	startServer(t, s)
	fi, err := os.Lstat(s.PipeName)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode %v: session users must be able to connect (SO_PEERCRED decides)", fi.Mode().Perm())
	}
}

func TestLinuxSocketBroadcastReachesTheHelper(t *testing.T) {
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), (&recHandler{}).handle)
	s.AllowPeer = func(Peer) bool { return true }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	send(t, c, Message{Type: TypePing})
	_ = recv(t, r) // registered
	body, _ := json.Marshal(JustifyReq{CorrelationID: "corr-1", Path: "/media/alice/USB/a.docx"})
	s.Broadcast(Message{Type: TypeDLPJustifyReq, Body: body})
	m := recv(t, r)
	if m.Type != TypeDLPJustifyReq || !strings.Contains(string(m.Body), "corr-1") {
		t.Fatalf("broadcast %+v", m)
	}
}

// The default policy: root, or a user with a local seat session (logind). Not every local account.
func TestLinuxDefaultPeerPolicyIsRootOrASeatUser(t *testing.T) {
	old := osuser.LocalSessionUIDs
	t.Cleanup(func() { osuser.LocalSessionUIDs = old })
	osuser.LocalSessionUIDs = func() (map[uint32]bool, error) { return map[uint32]bool{1000: true}, nil }
	if !DefaultAllowPeer(Peer{UID: 0}) || !DefaultAllowPeer(Peer{UID: 1000}) {
		t.Fatal("root and the seat user must be allowed")
	}
	if DefaultAllowPeer(Peer{UID: 33}) || DefaultAllowPeer(Peer{UID: 1001}) {
		t.Fatal("a daemon account or a user with no seat session must be refused")
	}
	osuser.LocalSessionUIDs = func() (map[uint32]bool, error) { return nil, os.ErrPermission }
	if DefaultAllowPeer(Peer{UID: 1000}) {
		t.Fatal("when logind cannot be asked only root is allowed")
	}
	if !DefaultAllowPeer(Peer{UID: 0}) {
		t.Fatal("root is always allowed")
	}
}

// L3 (trust): the session helper reports the user's NSS store. That type has no Windows pipe
// counterpart; it passes only when registered, and its handler is told the sender by the kernel
// (SO_PEERCRED), never by the message.
func TestLinuxSocketPeerHandlerIsToldTheSenderByTheKernel(t *testing.T) {
	var mu sync.Mutex
	var got []Peer
	RegisterPeerHandler("test.report", func(p Peer, m Message) (*Message, error) {
		mu.Lock()
		got = append(got, p)
		mu.Unlock()
		return &Message{Type: TypeStatus, Body: []byte(`{"ok":true}`)}, nil
	})
	t.Cleanup(func() { peerHandlers.Lock(); delete(peerHandlers.m, "test.report"); peerHandlers.Unlock() })
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(Peer) bool { return true }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	send(t, c, Message{Type: "test.report", ID: "1", Body: json.RawMessage(`{"uid":0}`)})
	if m := recv(t, r); m.Type != TypeStatus {
		t.Fatalf("reply %+v", m)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].UID != uint32(os.Getuid()) || got[0].PID != int32(os.Getpid()) {
		t.Fatalf("peer %+v: the kernel's sender, whatever the body claims", got)
	}
	if len(h.types()) != 0 {
		t.Fatalf("a peer-handled type also reached the pipe handler: %v", h.types())
	}
}

// Orders for one user's helper go to that user's connections only.
func TestLinuxSocketSendToUIDReachesOnlyThatUser(t *testing.T) {
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), (&recHandler{}).handle)
	s.AllowPeer = func(Peer) bool { return true }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	send(t, c, Message{Type: TypePing})
	_ = recv(t, r) // registered
	if n := s.SendToUID(uint32(os.Getuid())+1, Message{Type: "trust.nss.order", ID: "other"}); n != 0 {
		t.Fatalf("an order for another uid reached %d client(s)", n)
	}
	if n := s.SendToUID(uint32(os.Getuid()), Message{Type: "trust.nss.order", ID: "mine"}); n != 1 {
		t.Fatalf("SendToUID reached %d, want this user's 1 client", n)
	}
	if m := recv(t, r); m.ID != "mine" {
		t.Fatalf("got %+v, want only the order for this uid", m)
	}
}

// The helper takes orders only from the root service: Dial checks who listens.
func TestLinuxDialChecksWhoServesTheSocket(t *testing.T) {
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), (&recHandler{}).handle)
	s.AllowPeer = func(Peer) bool { return true }
	startServer(t, s)
	c, err := Dial(context.Background(), s.PipeName)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.UID != uint32(os.Getuid()) || c.Server.PID != int32(os.Getpid()) {
		t.Fatalf("server peer %+v", c.Server)
	}
	_ = c.Close()
	if os.Geteuid() == 0 {
		t.Skip("the server is root here")
	}
	old := trustServerUID
	t.Cleanup(func() { trustServerUID = old })
	trustServerUID = func(uid uint32) bool { return uid == 0 } // as in a session helper
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := Dial(ctx, s.PipeName); err == nil || !strings.Contains(err.Error(), "not by root") {
		t.Fatalf("a socket served by a user must be refused by the helper, got %v", err)
	}
}
