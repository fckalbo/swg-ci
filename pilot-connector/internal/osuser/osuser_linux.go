//go:build linux

package osuser

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// W7-LINUX L1 parity rows 7 and 19: the person at the PC, from logind (the counterpart of the WTS
// console session on Windows). The active session of seat0, of class "user" (not the greeter, not
// a lock screen), local (not remote), and not a system account (uid below UID_MIN of
// /etc/login.defs, root, nobody). Nothing is taken from the environment (USER, SUDO_USER): the
// service runs as root and those name whoever started it. When logind cannot be asked the answer
// is nobody, never a guess.

const loginctlTimeout = 5 * time.Second

// Swapped by tests: they never ask the real logind.
var (
	runLoginctl   = defaultRunLoginctl
	loginDefsPath = "/etc/login.defs"
	// loginctlPath is run by its absolute path: exec.Command looks a bare name up in the service's
	// own PATH (not cmd.Env), so a loginctl planted earlier there would name the signed-in user.
	// Same rule as the trust area (ca/host_linux.go loginctlTool).
	loginctlPath = "/usr/bin/loginctl"
)

// LocalSessionUIDs are the uids with a local session on seat0 that is active or online (a user
// switched away from): the counterpart of the IU (interactive users) group on the Windows pipe.
// An error when logind cannot be asked: never an empty list that looks like an answer.
var LocalSessionUIDs = localSessionUIDs

func defaultRunLoginctl(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, loginctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, loginctlPath, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("loginctl %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func props(raw []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func seat0(ctx context.Context) (active string, sessions []string, err error) {
	raw, err := runLoginctl(ctx, "show-seat", "seat0", "-p", "ActiveSession", "-p", "Sessions")
	if err != nil {
		return "", nil, err
	}
	p := props(raw)
	return p["ActiveSession"], strings.Fields(p["Sessions"]), nil
}

func showSession(ctx context.Context, id string) (map[string]string, error) {
	raw, err := runLoginctl(ctx, "show-session", id, "-p", "Name", "-p", "User", "-p", "Class", "-p", "Type", "-p", "Remote", "-p", "State", "-p", "Seat")
	if err != nil {
		return nil, err
	}
	return props(raw), nil
}

// uidMin is UID_MIN of login.defs (1000 when it is not set or not readable).
func uidMin() uint64 {
	raw, err := os.ReadFile(loginDefsPath)
	if err != nil {
		return 1000
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "UID_MIN" {
			if n, err := strconv.ParseUint(f[1], 10, 32); err == nil {
				return n
			}
		}
	}
	return 1000
}

// personSession: a local "user" session on seat0 of a person (not a system account), in one of
// the given states. Returns its uid.
func personSession(p map[string]string, states ...string) (uint32, bool) {
	if p["Class"] != "user" || p["Remote"] == "yes" || p["Seat"] != "seat0" || p["Name"] == "" {
		return 0, false
	}
	okState := false
	for _, s := range states {
		okState = okState || p["State"] == s
	}
	if !okState {
		return 0, false
	}
	uid, err := strconv.ParseUint(p["User"], 10, 32)
	if err != nil || uid == 0 || uid == 65534 || uid == 4294967295 || uid < uidMin() {
		return 0, false
	}
	return uint32(uid), true
}

func lookupInteractive() string {
	ctx := context.Background()
	active, _, err := seat0(ctx)
	if err != nil || active == "" {
		return ""
	}
	p, err := showSession(ctx, active)
	if err != nil {
		return ""
	}
	if _, ok := personSession(p, "active"); !ok {
		return ""
	}
	return p["Name"]
}

func localSessionUIDs() (map[uint32]bool, error) {
	ctx := context.Background()
	_, sessions, err := seat0(ctx)
	if err != nil {
		return nil, err
	}
	out := map[uint32]bool{}
	for _, id := range sessions {
		p, err := showSession(ctx, id)
		if err != nil {
			continue // the session ended between the two questions
		}
		if uid, ok := personSession(p, "active", "online"); ok {
			out[uid] = true
		}
	}
	return out, nil
}
