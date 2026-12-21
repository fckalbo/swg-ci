//go:build linux

package ca

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// toolTimeout bounds every tool the Linux trust code runs (update-ca-certificates also runs the
// distro's update.d hooks, e.g. the Java keystore; certutil; loginctl; getent). A hung tool fails
// the step; it never blocks the reconcile.
const toolTimeout = 2 * time.Minute

// Absolute tool paths (Debian/Ubuntu): no PATH lookup, so a planted binary earlier on PATH is never run.
const (
	loginctlTool = "/usr/bin/loginctl"
	getentTool   = "/usr/bin/getent"
	certutilTool = "/usr/bin/certutil"
	runuserTool  = "/usr/sbin/runuser"
)

// Host is everything the Linux trust code touches on the machine (W7-LINUX L3). The agent uses the
// real one; tests point Root at a temp tree and replace the tools, the uid, the clock and the
// session list, so no test writes under /etc or /usr or runs a real trust tool.
type Host struct {
	// Root is put in front of every system path ("" = the real filesystem). Paths recorded in the
	// trust manifest, the Firefox policy and reports are always the real ones, without Root.
	Root string
	// Run runs a tool by absolute path with toolTimeout and returns its combined output.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Euid is the effective uid: the machine stores are changed only as root.
	Euid func() int
	// Now is the clock.
	Now func() time.Time
	// Sessions lists the uids of the signed-in graphical sessions (logind), each once.
	Sessions func(ctx context.Context) ([]uint32, error)
	// LookupUser gives a uid's login name and home from the passwd database (purge only).
	LookupUser func(ctx context.Context, uid uint32) (name, home string, err error)
}

var host Host

func init() { host = realHost() } // in init: the real tools below call through host itself

func realHost() Host {
	return Host{
		Run:  runTool,
		Euid: os.Geteuid,
		Now:  time.Now,
		Sessions: func(ctx context.Context) ([]uint32, error) {
			return logindSessions(ctx, host.Run)
		},
		LookupUser: func(ctx context.Context, uid uint32) (string, string, error) {
			return getentUser(ctx, host.Run, uid)
		},
	}
}

// SetHostForTest swaps the host for a test in another package (the internal/app rotation test) and
// returns the function that puts the previous one back. The agent never calls it.
func SetHostForTest(h Host) (restore func()) {
	prev := host
	host = h
	return func() { host = prev }
}

// sysPath is the system path p (absolute) on this host, under Root.
func sysPath(p string) string {
	if host.Root == "" {
		return p
	}
	return filepath.Join(host.Root, p)
}

func runTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return out, fmt.Errorf("%s timed out after %s", filepath.Base(name), toolTimeout)
	}
	if err != nil {
		return out, fmt.Errorf("%s: %w: %s", filepath.Base(name), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// logindSessions lists the uids of the signed-in graphical sessions through loginctl (the CLI over
// logind's public API): class "user" (not the greeter), type x11, wayland or mir, not closing. Any
// error fails the whole list: the caller must not read "nobody is signed in" from a failure.
func logindSessions(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error)) ([]uint32, error) {
	out, err := run(ctx, loginctlTool, "list-sessions", "--no-legend")
	if err != nil {
		return nil, err
	}
	seen := map[uint32]bool{}
	var uids []uint32
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		uid, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("loginctl list-sessions: unexpected line %q", line)
		}
		props, err := run(ctx, loginctlTool, "show-session", f[0], "-p", "Type", "-p", "Class", "-p", "State")
		if err != nil {
			return nil, err
		}
		kv := keyValues(props)
		if kv["Class"] != "user" || kv["State"] == "closing" {
			continue
		}
		switch kv["Type"] {
		case "x11", "wayland", "mir":
		default:
			continue
		}
		if !seen[uint32(uid)] {
			seen[uint32(uid)] = true
			uids = append(uids, uint32(uid))
		}
	}
	return uids, nil
}

func keyValues(out []byte) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			kv[k] = v
		}
	}
	return kv
}

// getentUser reads the passwd entry through getent, so directory users (SSSD, LDAP) resolve too.
func getentUser(ctx context.Context, run func(context.Context, string, ...string) ([]byte, error), uid uint32) (string, string, error) {
	out, err := run(ctx, getentTool, "passwd", strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", "", err
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) < 7 || f[0] == "" || !filepath.IsAbs(f[5]) {
		return "", "", fmt.Errorf("getent passwd %d: unexpected answer", uid)
	}
	return f[0], f[5], nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
