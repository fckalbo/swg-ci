//go:build !windows && !linux

package ipc

import (
	"context"
	"fmt"
)

// Client is unavailable off Windows.
type Client struct {
	PipeName string
	OnNotify func(Message)
}

func Dial(_ context.Context, pipeName string) (*Client, error) {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	return nil, fmt.Errorf("named pipe IPC only on Windows (%s)", pipeName)
}

func (c *Client) Close() error { return nil }

func (c *Client) Call(_ Message) error { return fmt.Errorf("ipc unavailable") }

func (c *Client) GetHealth() error { return fmt.Errorf("ipc unavailable") }

func (c *Client) PostDLPEvent(_ any) error { return fmt.Errorf("ipc unavailable") }
