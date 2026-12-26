//go:build windows

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
)

// Client talks to the agent service over a named pipe.
type Client struct {
	PipeName string
	mu       sync.Mutex
	conn     net.Conn
	r        *bufio.Reader
	w        *bufio.Writer
	OnNotify func(Message) // unsolicited (justify req, etc.)
	done     chan struct{}
}

func Dial(ctx context.Context, pipeName string) (*Client, error) {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	var conn net.Conn
	var err error
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err = winio.DialPipeContext(ctx, pipeName)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("dial pipe %s: %w", pipeName, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	c := &Client{
		PipeName: pipeName,
		conn:     conn,
		r:        bufio.NewReader(conn),
		w:        bufio.NewWriter(conn),
		done:     make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// Done is closed when the connection to the service ends (W7 AS-7: the tray dials again, so its
// session's tray-alive signal comes back after a service restart).
func (c *Client) Done() <-chan struct{} { return c.done }

func (c *Client) readLoop() {
	defer close(c.done)
	for {
		line, err := c.r.ReadBytes('\n')
		if err != nil {
			return
		}
		var msg Message
		if json.Unmarshal(line, &msg) != nil {
			continue
		}
		if c.OnNotify != nil {
			c.OnNotify(msg)
		}
	}
}

// Call sends a request (fire-and-forget for event types; waits briefly for typed replies when ID set).
func (c *Client) Call(msg Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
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
