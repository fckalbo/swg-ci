//go:build linux

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// Client talks to the agent service over its Unix socket (the Linux counterpart of the pipe
// client: same calls, same wire). Dial checks with SO_PEERCRED that the process listening is root
// (or this client's own user, for tests and a foreground run): a session helper takes orders only
// from the root service.
type Client struct {
	PipeName string // the socket path
	Server   Peer   // the listening process, from the kernel
	mu       sync.Mutex
	conn     net.Conn
	r        *bufio.Reader
	w        *bufio.Writer
	OnNotify func(Message) // replies and unsolicited messages (justify req, ...)
}

func Dial(ctx context.Context, pipeName string) (*Client, error) {
	if pipeName == "" || pipeName == DefaultPipeName {
		pipeName = DefaultSocketPath
	}
	var conn net.Conn
	var err error
	var d net.Dialer
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err = d.DialContext(ctx, "unix", pipeName)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("dial socket %s: %w", pipeName, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	server, err := peerOf(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socket %s: who is listening: %w", pipeName, err)
	}
	if !trustServerUID(server.UID) {
		_ = conn.Close()
		return nil, fmt.Errorf("socket %s is served by uid %d, not by root: refused", pipeName, server.UID)
	}
	c := &Client{PipeName: pipeName, Server: server, conn: conn, r: bufio.NewReader(conn), w: bufio.NewWriter(conn)}
	go c.readLoop()
	return c, nil
}

// trustServerUID: root, or this process's own user (tests swap it).
var trustServerUID = func(uid uint32) bool { return uid == 0 || int(uid) == os.Geteuid() }

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *Client) readLoop() {
	for {
		line, err := c.r.ReadBytes('\n')
		if err != nil {
			return
		}
		var msg Message
		if json.Unmarshal(line, &msg) != nil {
			continue
		}
		c.mu.Lock()
		fn := c.OnNotify
		c.mu.Unlock()
		if fn != nil {
			fn(msg)
		}
	}
}

// SetOnNotify replaces OnNotify under the client's lock (the read loop may already be running:
// a broadcast can arrive right after Dial). W7-LINUX L4: the session helper uses it.
func (c *Client) SetOnNotify(fn func(Message)) {
	c.mu.Lock()
	c.OnNotify = fn
	c.mu.Unlock()
}

// Call sends one message.
func (c *Client) Call(msg Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := c.w.Write(append(raw, '\n')); err != nil {
		return err
	}
	return c.w.Flush()
}

// GetHealth asks the service for a health snapshot.
func (c *Client) GetHealth() error {
	return c.Call(Message{Type: TypeHealthGet, ID: "health-1"})
}

// PostDLPEvent forwards a session-channel event to the service.
func (c *Client) PostDLPEvent(body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return c.Call(Message{Type: TypeDLPEvent, Body: raw})
}
