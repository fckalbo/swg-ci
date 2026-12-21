//go:build linux

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

const usageText = `Usage: amastan-agent session [--status | --enrol] [--lang en|fr|ar]

  (no option)  The session helper (the systemd --user unit amastan-agent-session.service, or the
               XDG autostart entry, starts it in each desktop session; one per session).
  --status     Show the agent's status in a window (printed when no window can be shown).
  --enrol      Open the enrolment window: shows the appliance and its check code, asks for the
               enrolment code and enrols this PC with an administrator password.
  --lang       The language of the windows (default: the session's locale).
`

// Main runs `amastan-agent session ...` and returns the exit code (2: usage).
func Main(args []string, stdout, stderr io.Writer) int {
	mode, langArg := "run", ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--status", "--enrol":
			if mode != "run" {
				fmt.Fprint(stderr, usageText)
				return 2
			}
			mode = a[2:]
		case "--lang":
			if i+1 >= len(args) {
				fmt.Fprint(stderr, usageText)
				return 2
			}
			i++
			langArg = args[i]
		case "-h", "--help", "help":
			fmt.Fprint(stdout, usageText)
			return 0
		default:
			fmt.Fprint(stderr, usageText)
			return 2
		}
	}
	sys := RealSys{}
	lang := LangFromEnv(sys.Getenv)
	if langArg != "" {
		lang = ParseLang(langArg)
	}
	h := &Helper{
		Sys:       sys,
		Dial:      DialSocket(ipc.DefaultSocketPath),
		ServerUID: 0,
		Lang:      lang,
		BundleDir: DefaultBundleDir,
		Log:       log.New(stderr, "", log.LstdFlags),
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if sys.Geteuid() == 0 {
		fmt.Fprintln(stderr, "ERROR:", ErrRoot)
		return 1
	}
	switch mode {
	case "status":
		return h.ShowStatus(ctx, stdout)
	case "enrol":
		return h.Enrol(ctx, stderr)
	}
	release, ok, err := lockSession(sys.Getenv("XDG_RUNTIME_DIR"))
	if err != nil {
		fmt.Fprintln(stderr, "ERROR:", err)
		return 1
	}
	if !ok {
		// The systemd --user unit and the XDG autostart entry may both start it: one is enough.
		fmt.Fprintln(stderr, "amastan-agent session: already running in this session")
		return 0
	}
	defer release()
	h.AutoEnrol = true
	if err := h.Run(ctx); err != nil {
		fmt.Fprintln(stderr, "ERROR:", err)
		return 1
	}
	return 0
}

// lockSession takes the per-user lock in XDG_RUNTIME_DIR (0700, the user's own). ok is false when
// another helper of this user holds it.
func lockSession(runtimeDir string) (release func(), ok bool, err error) {
	if runtimeDir == "" {
		return nil, false, errors.New("XDG_RUNTIME_DIR is not set: not a desktop session of a signed-in user")
	}
	f, err := os.OpenFile(filepath.Join(runtimeDir, "amastan-agent-session.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("session lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("session lock: %w", err)
	}
	return func() { _ = f.Close() }, true, nil
}

// QueryHealth asks the service for its health over a fresh connection (the status window).
func (h *Helper) QueryHealth(ctx context.Context) (*ipc.HealthBody, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := h.Dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if c.ServerUID() != h.ServerUID {
		return nil, fmt.Errorf("the agent socket is served by uid %d, not by root: refused", c.ServerUID())
	}
	ch := make(chan ipc.HealthBody, 1)
	c.SetOnNotify(func(m ipc.Message) {
		var hb ipc.HealthBody
		if m.Type == ipc.TypeHealth && json.Unmarshal(m.Body, &hb) == nil {
			select {
			case ch <- hb:
			default:
			}
		}
	})
	if err := c.Call(ipc.Message{Type: ipc.TypeHealthGet, ID: "status-window"}); err != nil {
		return nil, err
	}
	select {
	case hb := <-ch:
		return &hb, nil
	case <-ctx.Done():
		return nil, errors.New("the service did not answer")
	}
}

// ShowStatus is the status window (`amastan-agent session --status`, the menu entry).
func (h *Helper) ShowStatus(ctx context.Context, stdout io.Writer) int {
	h.defaults()
	env := Detect(ctx, h.Sys)
	hb, err := h.QueryHealth(ctx)
	text := StatusText(h.Lang, env, hb, err)
	showText(ctx, h.Sys, env, h.Lang, h.Lang.T("status.title"), text, func(s string) { fmt.Fprint(stdout, s) })
	return 0
}
