//go:build linux

// Package linuxpolicy is the machine policy the Linux agent sets for the network area (W7-LINUX
// L2, parity rows 8, 10, 11, 21 and the network part of 18): the direct proxy in every place a
// Linux desktop reads one (GNOME dconf with locks, /etc/environment, apt, Chrome / Chromium /
// Firefox policy files, deb and snap), DoH off in the same browser files, the nftables anti-bypass
// table, the DNS intent, and the ledger that lets an uninstall remove exactly what the agent added.
//
// Every path is taken under Host.Root and every command goes through Host.Run, so tests use a
// temporary root and a fake runner (linuxpolicytest) and never touch the real /etc or run nft.
package linuxpolicy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// commandTimeout bounds every command the agent runs (nft, dconf, apt-config, systemctl).
const commandTimeout = 10 * time.Second

// Runner runs the system tools the agent needs.
type Runner interface {
	// Run runs name with args, feeding stdin when it is not nil, and returns stdout. A non-zero
	// exit is an error that carries stderr.
	Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
	// Has reports whether the tool is installed (at its absolute path on a PC).
	Has(name string) bool
}

// Host is the machine the policy is set on.
type Host struct {
	// Root is "/" on a PC; tests use a temporary folder.
	Root string
	// StateDir holds the ledger; "" is the agent state folder (state.Dir()).
	StateDir string
	Run      Runner
	// Now is the clock for the ledger's applied times; nil is time.Now.
	Now func() time.Time
}

// System is the PC the agent runs on.
func System() *Host { return &Host{Root: "/", Run: execRunner{}} }

// mu serialises every change to the policy files and the ledger in this process: the network and
// browser areas share the browser policy files.
var mu sync.Mutex

type execRunner struct{}

// toolPaths: every tool the area runs, by absolute path (round 3), as the trust area runs
// update-ca-certificates: PATH never picks the program. Debian and Ubuntu (merged /usr) paths.
var toolPaths = map[string]string{
	"nft":        "/usr/sbin/nft",
	"dconf":      "/usr/bin/dconf",
	"apt-config": "/usr/bin/apt-config",
	"systemctl":  "/usr/bin/systemctl",
	"snap":       "/usr/bin/snap",
}

// toolPath is the absolute path of a known tool; an unknown name is never looked up.
func toolPath(name string) (string, error) {
	p, ok := toolPaths[name]
	if !ok {
		return "", fmt.Errorf("%s: not a tool the agent runs", name)
	}
	return p, nil
}

func (execRunner) Has(name string) bool {
	p, err := toolPath(name)
	if err != nil {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

func (execRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	path, err := toolPath(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (h *Host) stateDir() string {
	if h.StateDir != "" {
		return h.StateDir
	}
	return state.Dir()
}

func (h *Host) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// p maps an absolute PC path under Root.
func (h *Host) p(path string) string { return filepath.Join(h.Root, path) }

// needRoot refuses before anything is written: machine policy is root's to change. A temporary
// root (tests) is not the PC, so it is not checked there.
func (h *Host) needRoot() error {
	if filepath.Clean(h.Root) == "/" && os.Geteuid() != 0 {
		return errors.New("the Linux agent must run as root to change machine policy")
	}
	return nil
}

// exists reports whether path exists (a link to a folder counts).
func (h *Host) exists(path string) bool {
	_, err := os.Stat(h.p(path))
	return err == nil
}

// readFile returns the file at path, and false when it does not exist.
func (h *Host) readFile(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(h.p(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

// writeFile replaces path with data atomically (a temporary file in the same folder, then rename),
// keeping the mode and owner of a file that was there (0644 root for a new one). Missing folders
// are created 0755, and each is recorded for area so the uninstall can remove it. It reports
// whether the content changed.
func (h *Host) writeFile(m *Manifest, area, path string, data []byte) (bool, error) {
	old, had, err := h.readFile(path)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	if had && bytes.Equal(old, data) {
		return false, nil
	}
	if err := h.mkdirs(m, area, filepath.Dir(path)); err != nil {
		return false, err
	}
	full := h.p(path)
	mode, uid, gid := os.FileMode(0o644), -1, -1
	if st, err := os.Stat(full); err == nil {
		mode = st.Mode().Perm()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(sys.Uid), int(sys.Gid)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(full), ".amastan-*")
	if err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if err := syncFile(tmp); err != nil {
		tmp.Close()
		return false, fmt.Errorf("write %s: sync: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if uid >= 0 {
		if err := os.Chown(tmp.Name(), uid, gid); err != nil {
			return false, fmt.Errorf("write %s: %w", path, err)
		}
	}
	if err := os.Rename(tmp.Name(), full); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	if err := syncDir(filepath.Dir(full)); err != nil {
		return true, fmt.Errorf("write %s: sync the folder: %w", path, err)
	}
	return true, nil
}

// syncFile and syncDir make a write durable (L2 N3): the new content reaches the disk before the
// rename replaces the old file, and the rename itself after it, so a power cut leaves the old file
// or the new one, never an empty one. Tests replace them (export_test.go).
var (
	syncFile = func(f *os.File) error { return f.Sync() }
	syncDir  = func(dir string) error {
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer d.Close()
		return d.Sync()
	}
)

// writePrivate replaces name in the agent's state folder (root 0600) atomically and durably: the
// policy ledger and the kept firewall script.
func (h *Host) writePrivate(name string, data []byte) error {
	dir := h.stateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".amastan-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := syncFile(tmp); err != nil {
		tmp.Close()
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync the folder: %w", err)
	}
	return nil
}

// mkdirs creates dir and any missing parent, recording each one created.
func (h *Host) mkdirs(m *Manifest, area, dir string) error {
	var missing []string
	for d := dir; d != "/" && d != "." && !h.exists(d); d = filepath.Dir(d) {
		missing = append(missing, d)
	}
	for i := len(missing) - 1; i >= 0; i-- {
		if err := os.Mkdir(h.p(missing[i]), 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("create %s: %w", missing[i], err)
		}
		m.record(Entry{Area: area, Kind: KindDir, Path: missing[i]})
	}
	return nil
}

// removeFile deletes path; a file already gone is not an error.
func (h *Host) removeFile(path string) (bool, error) {
	err := os.Remove(h.p(path))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("remove %s: %w", path, err)
	}
	return true, nil
}
