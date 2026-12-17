package agent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Default paths on the appliance.
const (
	DefaultSocket    = "/run/amastan-agent/agent.sock"
	DefaultTokenFile = "/run/amastan-agent/token"
	DefaultCertPath  = "/opt/amastan/certs/admin-ui/admin-ui.crt"
)

// SidecarGID is the sidecar containers' group (docker-compose.yml sidecar-a `user: "10005:10005"`;
// update.SidecarGID is the same value, pinned by a test). Only the sidecars run with it.
const SidecarGID = 10005

// Modes of the agent's run directory, socket and token: root-owned, group SidecarGID, never
// world. sidecar-a (uid/gid 10005, read-only bind mount of the directory) must enter the directory,
// connect to the socket and read the token; the token still guards every route (proof33 run 5:
// with 0750/0600/0600 root:root the sidecar got "host agent unreachable" on every built appliance).
const (
	runDirMode = 0o750
	socketMode = 0o660
	tokenMode  = 0o640
)

// shareWithSidecar sets mode and, when running as root, owner root:SidecarGID on path, without
// following a symlink. As a non-root user (tests) only the mode is set.
func shareWithSidecar(path string, mode os.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", path)
	}
	if os.Geteuid() == 0 {
		if err := os.Lchown(path, 0, SidecarGID); err != nil {
			return err
		}
	}
	return os.Chmod(path, mode)
}

// prepareRunDir makes dir (0750, root:SidecarGID) and refuses one that is not a real directory.
func prepareRunDir(dir string) error {
	if err := os.MkdirAll(dir, runDirMode); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a real directory", dir)
	}
	return shareWithSidecar(dir, runDirMode)
}

// EnsureToken returns the shared token in path, creating it if missing (0640, root:SidecarGID,
// in a 0750 root:SidecarGID directory). It lives next to the socket on tmpfs (/run), so it is
// made on the appliance, never at image build, and is new after every boot. sidecar-a reads it
// from the same read-only mount as the socket (SWG_HOST_AGENT_TOKEN_FILE). A token kept from an
// earlier start gets the same mode and owner again.
func EnsureToken(path string) (string, error) {
	if err := prepareRunDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	if raw, err := os.ReadFile(path); err == nil {
		if tok := strings.TrimSpace(string(raw)); len(tok) >= 32 {
			return tok, shareWithSidecar(path, tokenMode)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", err
	}
	_, werr := f.WriteString(tok + "\n")
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = shareWithSidecar(tmp, tokenMode)
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return "", werr
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tok, nil
}

// Listen opens the Unix socket (0660, root:SidecarGID), replacing a stale one. sidecar-a reaches
// it through a read-only bind mount of its directory; the token guards every route.
func Listen(socket string) (net.Listener, error) {
	if err := prepareRunDir(filepath.Dir(socket)); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", socket)
		}
		_ = os.Remove(socket)
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := shareWithSidecar(socket, socketMode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve runs the API on ln until ctx ends.
func Serve(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// ProbeHTTPS reports whether the Admin UI answers TLS on host:8443. It only
// checks that something speaks TLS there; it does not trust the certificate.
func ProbeHTTPS(host string) bool {
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, HTTPSPort), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // reachability probe only; nothing is sent
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
