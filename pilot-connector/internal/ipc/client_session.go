package ipc

import (
	"errors"
	"net"
	"strings"
	"sync"
)

// W7 AS-7: the pipe client's session and the tray-alive signal (CTO ruling W-4). The Windows
// server measures each client when it connects (GetNamedPipeClientProcessId, then MeasureClient:
// ProcessIdToSessionId and QueryFullProcessImageName) and runs ServeClient with it. A session's
// tray is alive while a connection from that session, whose image is the installed tray binary
// and that said tray.hello, stays open: no registry, no file, no new pipe.

// ClientSession is what the server measured about the pipe client's process: its Windows session,
// and whether its image is the installed tray binary (CTO ruling W7 AS-5/AS-7 questions, point 1).
// Any other client (the CLI, a copy of the tray elsewhere, an image that cannot be read) is a CLI
// client: never a tray, and never one that acknowledges the activity notice.
type ClientSession struct {
	ID   int
	Tray bool
}

// ClientProcs reads a client process's session and full image path (Windows: ProcessIdToSessionId
// and QueryFullProcessImageName in server_windows.go). An interface so the rule is tested off
// Windows.
type ClientProcs interface {
	SessionOf(pid uint32) (int, error)
	ImageOf(pid uint32) (string, error)
}

// MeasureClient measures the pipe client pid. installedTray is the full path of the tray binary
// in the service's own install folder, derived from the service's executable; never from the
// client, the registry or the environment. The image must equal it as a full path, compared
// case-insensitively. nil: the session cannot be read (such a client is never a tray, and its
// acks are refused).
func MeasureClient(pid uint32, procs ClientProcs, installedTray string) *ClientSession {
	if pid == 0 || procs == nil {
		return nil
	}
	session, err := procs.SessionOf(pid)
	if err != nil {
		return nil
	}
	c := &ClientSession{ID: session}
	if installedTray == "" {
		return c
	}
	if image, err := procs.ImageOf(pid); err == nil && strings.EqualFold(image, installedTray) {
		c.Tray = true
	}
	return c
}

// TrayRegistry knows which sessions have a tray connection open. Its lock is its own and is never
// held while a handler runs, so Alive can be called under the activity sensor's lock.
type TrayRegistry struct {
	mu        sync.Mutex
	conns     map[net.Conn]int // tray connection -> its session
	bySession map[int]int      // session -> open tray connections
}

// NewTrayRegistry returns an empty registry.
func NewTrayRegistry() *TrayRegistry {
	return &TrayRegistry{conns: map[net.Conn]int{}, bySession: map[int]int{}}
}

// Alive reports whether a tray connection from sessionID is open. Session 0 and below never are.
// A nil registry has no tray anywhere.
func (r *TrayRegistry) Alive(sessionID int) bool {
	if r == nil || sessionID <= 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bySession[sessionID] > 0
}

func (r *TrayRegistry) mark(conn net.Conn, sessionID int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.conns[conn]; ok {
		return
	}
	r.conns[conn] = sessionID
	r.bySession[sessionID]++
}

func (r *TrayRegistry) drop(conn net.Conn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.conns[conn]
	if !ok {
		return
	}
	delete(r.conns, conn)
	if r.bySession[id]--; r.bySession[id] <= 0 {
		delete(r.bySession, id)
	}
}

var errTraySession = errors.New("tray.hello: the pipe client is not the installed tray in a signed-in session")

// ServeClient runs the pipe protocol for one client as the server measured it (client nil: the
// measurement failed). Every message reaches h with Client set to a copy of that measurement,
// never to anything the client wrote. tray.hello marks the connection as its session's tray until
// the connection closes; it is refused for a client in session 0, one the server could not
// measure, or one whose image is not the installed tray binary.
func ServeClient(conn net.Conn, trays *TrayRegistry, client *ClientSession, h Handler) {
	if trays != nil {
		defer trays.drop(conn)
	}
	ServeConn(conn, func(msg Message) (*Message, error) {
		msg.Client = nil
		if client != nil {
			c := *client
			msg.Client = &c
		}
		if msg.Type == TypeTrayHello {
			if trays == nil || client == nil || client.ID <= 0 || !client.Tray {
				return nil, errTraySession
			}
			trays.mark(conn, client.ID)
			return &Message{Type: TypeStatus, ID: msg.ID, Body: []byte(`{"ok":true}`)}, nil
		}
		if h == nil {
			return nil, nil
		}
		return h(msg)
	})
}
