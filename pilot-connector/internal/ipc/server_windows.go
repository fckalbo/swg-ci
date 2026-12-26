//go:build windows

package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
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
	trays    *TrayRegistry
	trayExe  string // the installed tray binary, next to this service's executable ("": none)
}

// trayExeName is the tray binary the installer puts in the service's install folder.
const trayExeName = "SWG-Agent.exe"

// installedTrayPath is the tray binary in the folder this service runs from: the admin-only
// install folder. It comes from the service's own executable only, never from a client, the
// registry or the environment. "" (no tray counts) when the executable cannot be read.
func installedTrayPath() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		log.Printf("swg-agent pipe: own executable unknown, no client counts as the tray (%v)", err)
		return ""
	}
	return filepath.Join(filepath.Dir(exe), trayExeName)
}

func NewServer(pipeName string, h Handler) *Server {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	return &Server{PipeName: pipeName, Handler: h, clients: map[net.Conn]struct{}{}, trays: NewTrayRegistry(), trayExe: installedTrayPath()}
}

// Trays says which sessions have their tray connected (W7 AS-7): the activity sensor's Trays.
func (s *Server) Trays() *TrayRegistry { return s.trays }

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
	ServeClient(conn, s.trays, pipeClient(conn, s.trayExe), s.Handler)
}

// pipeClient measures the pipe client's process (W7 AS-7): its session and whether its image is
// the installed tray, the facts the service gives a client's messages, never ones the client
// names. nil when the pid or the session cannot be read; such a client is never a tray and its
// acks are refused.
func pipeClient(conn net.Conn, trayExe string) *ClientSession {
	fc, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return nil
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(fc.Fd()), &pid); err != nil || pid == 0 {
		return nil
	}
	return MeasureClient(pid, winProcs{}, trayExe)
}

// winProcs reads a process's session and full image path.
type winProcs struct{}

func (winProcs) SessionOf(pid uint32) (int, error) {
	var session uint32
	if err := windows.ProcessIdToSessionId(pid, &session); err != nil {
		return 0, err
	}
	return int(session), nil
}

func (winProcs) ImageOf(pid uint32) (string, error) {
	if image := pipeClientImage(pid); image != "" {
		return image, nil
	}
	return "", fmt.Errorf("pid %d: image not readable", pid)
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
