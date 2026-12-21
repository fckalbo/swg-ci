//go:build linux

// Package session is the Linux session helper, `amastan-agent session` (W7-LINUX L4, parity rows
// 3, 12, 15 and 23). It runs as the signed-in user in the graphical session (systemd --user unit
// amastan-agent-session.service, XDG autostart as the fallback) and is the Linux counterpart of
// the Windows tray: it talks to the root service over /run/amastan-agent/agent.sock, takes orders
// only from a root server, and does in the user's session what root must not do there:
//
//   - the Chrome/Chromium NSS order of the trust area (ca.ApplyNSS on the user's own databases);
//   - the DLP justify dialog (same answers and 2-minute fallback as the Windows dashboard);
//   - safe-browsing (RBI) opens with xdg-open, as the user, never as root;
//   - status: a status window and desktop notifications (this build draws no tray icon, and says so);
//   - the first-run enrolment window (en/fr/ar), which hands the code to `amastan-agent enroll`
//     on stdin through pkexec.
//
// Every operating-system call goes through Sys, so tests fake the desktop: no D-Bus, X or
// Wayland is needed to test it.
package session

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"time"
)

// The tools the helper runs, by absolute path (never looked up on PATH).
const (
	zenityTool  = "/usr/bin/zenity"
	notifyTool  = "/usr/bin/notify-send"
	xdgOpenTool = "/usr/bin/xdg-open"
	pkexecTool  = "/usr/bin/pkexec"
	gdbusTool   = "/usr/bin/gdbus"
	agentBinary = "/usr/bin/amastan-agent"
)

// Cmd is one program run: an absolute path, its arguments, extra environment, and stdin.
type Cmd struct {
	Path  string
	Args  []string
	Env   []string // added to the session's environment
	Stdin []byte
}

// Result is how a program ended. Exit is its exit status.
type Result struct {
	Stdout, Stderr []byte
	Exit           int
}

// Sys is the operating system as the helper sees it.
type Sys interface {
	// Run runs c and waits. The error is for a program that could not start or was stopped by
	// ctx; a non-zero exit status is a Result, not an error.
	Run(ctx context.Context, c Cmd) (Result, error)
	Have(path string) bool // an executable file at that absolute path
	Getenv(key string) string
	Geteuid() int
	Home() (string, error)
}

// RealSys is the desktop session this process runs in.
type RealSys struct{}

func (RealSys) Run(ctx context.Context, c Cmd) (Result, error) {
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	cmd.Env = append(os.Environ(), c.Env...)
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	res := Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.Exit = ee.ExitCode()
		return res, nil
	}
	return res, err
}

func (RealSys) Have(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

func (RealSys) Getenv(key string) string { return os.Getenv(key) }
func (RealSys) Geteuid() int             { return os.Geteuid() }
func (RealSys) Home() (string, error)    { return os.UserHomeDir() }
