//go:build linux

package ipc

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// W7-LINUX L7 round 2: TestLinuxSocketClosesOnAPeerNotAllowed failed under a loaded `go test ./...`.
// The server wrote the "not allowed" frame and closed at once, racing the refused client's first
// request: a request written after the close fails (EPIPE), and one still unread at the close
// resets the connection (ECONNRESET) instead of the client reading the frame. The server now reads
// (bounded in size and time) and drops the refused peer's first frame, then answers and closes.

// A refused client that writes its request a moment after connecting must still read the error
// frame and then the close: the server has not closed under it.
func TestLinuxSocketRefusedPeerThatWritesLateStillGetsTheFrame(t *testing.T) {
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(Peer) bool { return false }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	time.Sleep(300 * time.Millisecond)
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

// A refused client that sends nothing is not held open: it gets the frame and the close within the
// read bound, and nothing reaches the service.
func TestLinuxSocketRefusedSilentPeerIsAnsweredWithinTheBound(t *testing.T) {
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(Peer) bool { return false }
	startServer(t, s)
	_, r := rawConn(t, s.PipeName)
	start := time.Now()
	m := recv(t, r)
	if m.Type != TypeError || !strings.Contains(string(m.Body), "not allowed") {
		t.Fatalf("a refused peer gets one error frame, got %+v", m)
	}
	if _, err := r.ReadBytes('\n'); err == nil {
		t.Fatal("the connection of a refused peer must be closed")
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("a silent refused peer was held %v", d)
	}
	if len(h.types()) != 0 {
		t.Fatalf("the service saw a refused peer's message: %v", h.types())
	}
}

// A refused client that streams an endless line is cut at the bound, answered and closed; nothing
// reaches the service.
func TestLinuxSocketRefusedPeerWithAnEndlessFrameIsCut(t *testing.T) {
	h := &recHandler{}
	s := NewServer(filepath.Join(sockDir(t), "agent.sock"), h.handle)
	s.AllowPeer = func(Peer) bool { return false }
	startServer(t, s)
	c, r := rawConn(t, s.PipeName)
	go func() {
		chunk := []byte(strings.Repeat("x", 4096))
		for i := 0; i < 1024; i++ { // 4 MiB, no newline
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	}()
	line, err := r.ReadBytes('\n')
	if err == nil && !strings.Contains(string(line), "not allowed") {
		t.Fatalf("want the error frame, got %q", line)
	}
	if len(h.types()) != 0 {
		t.Fatalf("the service saw a refused peer's message: %v", h.types())
	}
}
