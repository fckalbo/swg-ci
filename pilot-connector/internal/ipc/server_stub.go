//go:build !windows && !linux

package ipc

import (
	"context"
	"fmt"
)

// Server is a no-op on non-Windows.
type Server struct {
	PipeName string
	Handler  Handler
}

func NewServer(pipeName string, h Handler) *Server {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	return &Server{PipeName: pipeName, Handler: h}
}

func (s *Server) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (s *Server) Broadcast(_ Message) {}

var _ = fmt.Sprintf
