//go:build windows

package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sync"
	"syscall"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// Server listens on a Windows named pipe.
type Server struct {
	PipeName string
	Handler  Handler
	mu       sync.Mutex
	clients  map[net.Conn]struct{}
}

func NewServer(pipeName string, h Handler) *Server {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	return &Server{PipeName: pipeName, Handler: h, clients: map[net.Conn]struct{}{}}
}

func (s *Server) Run(ctx context.Context) error {
	cfg := &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)",
		MessageMode:        false,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	}
	ln, err := winio.ListenPipe(s.PipeName, cfg)
	if err != nil {
		return fmt.Errorf("listen pipe %s: %w", s.PipeName, err)
	}
	defer ln.Close()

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
		s.mu.Lock()
		s.clients[conn] = struct{}{}
		s.mu.Unlock()
		logPipeClient(conn)
		go s.serveConn(conn)
	}
}

func (s *Server) serveConn(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.clients, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	ServeConn(conn, s.Handler)
}

func logPipeClient(conn net.Conn) {
	fc, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(fc.Fd()), &pid); err != nil || pid == 0 {
		log.Printf("swg-agent pipe client: pid unknown (%v)", err)
		return
	}
	log.Printf("swg-agent pipe client pid=%d image=%s", pid, pipeClientImage(pid))
}

func pipeClientImage(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var buf [windows.MAX_PATH]uint16
	n := uint32(len(buf))
	if err := queryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

var (
	modKernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	procQueryFullProcessImageName = modKernel32.NewProc("QueryFullProcessImageNameW")
)

func queryFullProcessImageName(h windows.Handle, flags uint32, buf *uint16, size *uint32) error {
	r, _, err := procQueryFullProcessImageName.Call(uintptr(h), uintptr(flags), uintptr(unsafe.Pointer(buf)), uintptr(unsafe.Pointer(size)))
	if r == 0 {
		if err != nil {
			return err
		}
		return syscall.EINVAL
	}
	return nil
}

// Broadcast sends a message to all connected clients (e.g. justify prompts).
func (s *Server) Broadcast(msg Message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.Marshal(msg)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	for c := range s.clients {
		_, _ = c.Write(raw)
	}
}
