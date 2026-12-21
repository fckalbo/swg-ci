//go:build linux

package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/osuser"
)

// W7-LINUX L1 item 7: the Linux counterpart of the named pipe \\.\pipe\swg-agent. A Unix stream
// socket in a root-owned directory (systemd RuntimeDirectory=amastan-agent, 0755). The socket file
// is 0666 so a session helper can connect; the kernel's SO_PEERCRED answer decides who is served
// (root, or a user with a local seat session: the IU group of the pipe's SDDL). The wire is the
// pipe's: one JSON Message per line. Only the types the Windows service serves on the pipe
// (app.go handleIPC) are passed to the service; anything else gets an error frame.

// DefaultSocketPath is the agent socket (DefaultPipeName maps to it on Linux).
const DefaultSocketPath = "/run/amastan-agent/agent.sock"

const (
	defaultMaxFrame = 1 << 20
	writeTimeout    = 5 * time.Second
	// A refused peer's first frame is read and dropped (never handled) before the error frame and
	// the close, so the close does not race its request (EPIPE / ECONNRESET instead of the frame).
	refusedFrameMax = 64 * 1024
	refusedReadWait = 2 * time.Second
)

// inboundTypes are the session-to-service types the Windows pipe serves.
var inboundTypes = map[string]bool{
	TypePing: true, TypeHealthGet: true,
	TypeSoftwareGet: true, TypeSoftwareInstall: true, TypeSoftwareJobGet: true,
	TypeDLPEvent: true, TypeDLPInlineReq: true, TypeDLPJustifyResp: true,
}

// Peer is the connecting process as the kernel reports it (SO_PEERCRED).
type Peer struct {
	PID      int32
	UID, GID uint32
}

// DefaultAllowPeer: root, or a uid with a local session on seat0 (logind). When logind cannot be
// asked only root is served.
func DefaultAllowPeer(p Peer) bool {
	if p.UID == 0 {
		return true
	}
	uids, err := osuser.LocalSessionUIDs()
	if err != nil {
		return false
	}
	return uids[p.UID]
}

// PeerHandler handles a Linux-only inbound type and is told who sent it (the kernel's answer,
// never a field of the message).
type PeerHandler func(peer Peer, msg Message) (*Message, error)

var peerHandlers struct {
	sync.Mutex
	m map[string]PeerHandler
}

// RegisterPeerHandler adds an inbound type that has no Windows pipe counterpart (the trust
// area's NSS report from the session helper, at the merge). Only registered types pass besides
// the Windows ones; the handler gets the sender's SO_PEERCRED identity. Register before NewServer.
func RegisterPeerHandler(typ string, h PeerHandler) {
	peerHandlers.Lock()
	defer peerHandlers.Unlock()
	if peerHandlers.m == nil {
		peerHandlers.m = map[string]PeerHandler{}
	}
	peerHandlers.m[typ] = h
}

// Server listens on the agent's Unix socket.
type Server struct {
	PipeName     string // the socket path (the field keeps its Windows name)
	Handler      Handler
	PeerHandlers map[string]PeerHandler // Linux-only inbound types (RegisterPeerHandler)
	AllowPeer    func(Peer) bool        // nil: DefaultAllowPeer
	MaxFrame     int                    // bytes per line; 0: 1 MiB

	mu      sync.Mutex
	clients map[net.Conn]*client
}

type client struct {
	lock sync.Mutex // one writer at a time: replies, broadcasts, SendToUID
	peer Peer
}

func NewServer(pipeName string, h Handler) *Server {
	if pipeName == "" || pipeName == DefaultPipeName {
		pipeName = DefaultSocketPath
	}
	ph := map[string]PeerHandler{}
	peerHandlers.Lock()
	for k, v := range peerHandlers.m {
		ph[k] = v
	}
	peerHandlers.Unlock()
	return &Server{PipeName: pipeName, Handler: h, PeerHandlers: ph, clients: map[net.Conn]*client{}}
}

// checkSocketDir accepts a directory (not a symlink) owned by root or this process's user that
// nobody else can write. It is created 0755 when missing (outside systemd).
func checkSocketDir(dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
		return fmt.Errorf("socket dir %s: %w", dir, err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("socket dir %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("socket dir %s is not a directory (or is a symlink): refused", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
		return fmt.Errorf("socket dir %s is not owned by root or this agent: refused", dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("socket dir %s is writable by group or others (mode %#o): refused", dir, fi.Mode().Perm())
	}
	return nil
}

// clearStale removes a socket file a stopped service left behind. Anything that is not a socket,
// or a socket someone still answers on, is refused and left alone.
func clearStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket: refused", path)
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		_ = c.Close()
		return fmt.Errorf("another agent is listening on %s", path)
	}
	return os.Remove(path)
}

func (s *Server) Run(ctx context.Context) error {
	path := s.PipeName
	if err := checkSocketDir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := clearStale(path); err != nil {
		return err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("listen socket %s: %w", path, err)
	}
	defer ln.Close()
	// The unit's UMask (0077) made it 0600: session users must be able to connect; SO_PEERCRED
	// decides who is served.
	if err := os.Chmod(path, 0o666); err != nil {
		return fmt.Errorf("socket %s: %w", path, err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go s.serveConn(conn)
	}
}

func peerOf(conn net.Conn) (Peer, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return Peer{}, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return Peer{}, err
	}
	if credErr != nil {
		return Peer{}, credErr
	}
	return Peer{PID: cred.Pid, UID: cred.Uid, GID: cred.Gid}, nil
}

func (s *Server) writeTo(conn net.Conn, lock *sync.Mutex, msg Message) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	lock.Lock()
	defer lock.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err = conn.Write(append(raw, '\n'))
	return err
}

func errorFrame(id, text string) Message {
	body, _ := json.Marshal(map[string]string{"error": text})
	return Message{Type: TypeError, ID: id, Body: body}
}

func (s *Server) serveConn(conn net.Conn) {
	defer conn.Close()
	cl := &client{}
	lock := &cl.lock
	peer, err := peerOf(conn)
	cl.peer = peer
	allow := s.AllowPeer
	if allow == nil {
		allow = DefaultAllowPeer
	}
	if err != nil || !allow(peer) {
		log.Printf("swg-agent socket client refused pid=%d uid=%d (%v)", peer.PID, peer.UID, err)
		_ = conn.SetReadDeadline(time.Now().Add(refusedReadWait))
		_, _ = readFrame(bufio.NewReaderSize(conn, 4096), refusedFrameMax) // dropped, never handled
		_ = s.writeTo(conn, lock, errorFrame("", fmt.Sprintf("peer uid %d not allowed on this socket", peer.UID)))
		return
	}
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", peer.PID))
	log.Printf("swg-agent socket client pid=%d uid=%d image=%s", peer.PID, peer.UID, exe)
	s.mu.Lock()
	s.clients[conn] = cl
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.clients, conn)
		s.mu.Unlock()
	}()

	max := s.MaxFrame
	if max <= 0 {
		max = defaultMaxFrame
	}
	r := bufio.NewReaderSize(conn, 64*1024)
	for {
		line, err := readFrame(r, max)
		if err != nil {
			if errors.Is(err, errFrameTooLong) {
				_ = s.writeTo(conn, lock, errorFrame("", "frame over the size limit"))
			}
			return
		}
		var msg Message
		if json.Unmarshal(line, &msg) != nil {
			continue
		}
		ph := s.PeerHandlers[msg.Type]
		if !inboundTypes[msg.Type] && ph == nil {
			_ = s.writeTo(conn, lock, errorFrame(msg.ID, fmt.Sprintf("message type %q not allowed on this socket", msg.Type)))
			continue
		}
		var reply *Message
		var herr error
		switch {
		case ph != nil:
			reply, herr = ph(peer, msg)
		case s.Handler != nil:
			reply, herr = s.Handler(msg)
		default:
			continue
		}
		if herr != nil {
			_ = s.writeTo(conn, lock, errorFrame(msg.ID, herr.Error()))
			continue
		}
		if reply != nil {
			if reply.ID == "" {
				reply.ID = msg.ID
			}
			if s.writeTo(conn, lock, *reply) != nil {
				return
			}
		}
	}
}

var errFrameTooLong = errors.New("frame too long")

// readFrame reads one newline-terminated line of at most max bytes.
func readFrame(r *bufio.Reader, max int) ([]byte, error) {
	var buf bytes.Buffer
	for {
		chunk, err := r.ReadSlice('\n')
		if buf.Len()+len(chunk) > max {
			return nil, errFrameTooLong
		}
		buf.Write(chunk)
		if err == nil {
			return buf.Bytes(), nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// Broadcast sends a message to every connected client (justify prompts, proxy intent).
func (s *Server) Broadcast(msg Message) {
	s.send(msg, func(Peer) bool { return true })
}

// SendToUID sends a message only to the clients whose SO_PEERCRED uid is uid (an order for one
// user's session helper, such as that user's NSS store) and returns how many it reached.
func (s *Server) SendToUID(uid uint32, msg Message) int {
	return s.send(msg, func(p Peer) bool { return p.UID == uid })
}

func (s *Server) send(msg Message, to func(Peer) bool) int {
	s.mu.Lock()
	targets := map[net.Conn]*client{}
	for c, cl := range s.clients {
		if to(cl.peer) {
			targets[c] = cl
		}
	}
	s.mu.Unlock()
	n := 0
	for c, cl := range targets {
		if s.writeTo(c, &cl.lock, msg) == nil {
			n++
		}
	}
	return n
}
