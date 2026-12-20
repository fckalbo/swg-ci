package support

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
)

// Fixed programs (absolute paths; no PATH lookup, no shell).
const (
	binAmastan     = "/usr/local/bin/amastan"
	binAmastanPriv = "/usr/local/sbin/amastan-priv"
	binDocker      = "/usr/bin/docker"
	binJournalctl  = "/usr/bin/journalctl"
	binSystemctl   = "/usr/bin/systemctl"
	binDf          = "/usr/bin/df"
	binFree        = "/usr/bin/free"
	binUptime      = "/usr/bin/uptime"
	binIP          = "/usr/bin/ip"
	binSS          = "/usr/bin/ss"
)

// MaxOutputBytes caps what one action prints.
const MaxOutputBytes = 4 << 20

// ErrNoWindow: support actions run only while a break-glass window is open.
var ErrNoWindow = errors.New("no support window is open on this appliance")

// Root runs support actions as root. Tests replace Exec, Window and Audit.
type Root struct {
	// Exec runs one fixed program, writing stdout and stderr to out.
	Exec func(ctx context.Context, out io.Writer, name string, args ...string) error
	// Window reports whether a break-glass window is open now.
	Window func(now time.Time) (bool, error)
	// Audit appends one line to the break-glass audit log.
	Audit func(event string) error
	// AuditTail returns the last n audit lines.
	AuditTail func(n int) ([]string, error)
	// ScanLogins records new support SSH logins from the journal (optional).
	ScanLogins func() error
	// Project is the Amastan compose project name.
	Project func() string
	Now     func() time.Time
}

// DefaultRoot is the production runner.
func DefaultRoot() *Root {
	return &Root{
		Exec: func(ctx context.Context, out io.Writer, name string, args ...string) error {
			cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed binaries, validated args
			cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C.UTF-8"}
			cmd.Dir = "/"
			cmd.Stdout, cmd.Stderr = out, out
			return cmd.Run()
		},
		Window: func(now time.Time) (bool, error) {
			rep, err := breakglass.ReadStatus(now)
			if err != nil {
				return false, err
			}
			return rep.Active, nil
		},
		Audit:      breakglass.AuditAppend,
		AuditTail:  breakglass.ReadRecentAuditLines,
		ScanLogins: breakglass.AuditSSHLoginsFromJournal,
		Project: func() string {
			p, _ := selftest.ResolveOperability(selftest.DefaultInstallRoot())
			return p
		},
		Now: time.Now,
	}
}

type cappedWriter struct {
	w    io.Writer
	left int
	cut  bool
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	n := len(p)
	if c.left <= 0 {
		c.cut = true
		return n, nil
	}
	if len(p) > c.left {
		p = p[:c.left]
		c.cut = true
	}
	c.left -= len(p)
	if _, err := c.w.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}

// Run validates words, checks the window, audits and runs the action.
func (r *Root) Run(words []string, out io.Writer) error {
	if r.ScanLogins != nil {
		_ = r.ScanLogins() // logins appear in the audit log before the commands they run
	}
	a, arg, err := Validate(words)
	if err != nil {
		// The menu forwards refused input too, so attempts are on record.
		_ = r.Audit("support-cmd-refused:invalid " + auditWord(words))
		return err
	}
	line := a.Name
	if arg != "" {
		line += " " + arg
	}
	open, err := r.Window(r.Now())
	if err != nil {
		_ = r.Audit("support-cmd-refused:status-unreadable " + line)
		return fmt.Errorf("support window status: %w", err)
	}
	if !open {
		_ = r.Audit("support-cmd-refused:no-window " + line)
		return ErrNoWindow
	}
	if a.Arg == ArgContainer {
		if err := r.checkContainer(arg); err != nil {
			_ = r.Audit("support-cmd-refused:unknown-container " + line)
			return err
		}
	}
	if err := r.Audit("support-cmd:" + line); err != nil {
		// No command runs unrecorded.
		return fmt.Errorf("audit log: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), a.Timeout)
	defer cancel()
	cw := &cappedWriter{w: out, left: MaxOutputBytes}
	runErr := r.run(ctx, a, arg, cw)
	if cw.cut {
		fmt.Fprintf(out, "\n[output cut at %d bytes]\n", MaxOutputBytes)
	}
	result := "ok"
	if runErr != nil {
		result = "error"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result = "timeout"
		}
	}
	_ = r.Audit("support-cmd-" + result + ":" + line)
	return runErr
}

// auditWord is the first word of a refused command, made safe for one audit
// line (no spaces or control characters, at most 40 bytes).
func auditWord(words []string) string {
	if len(words) == 0 {
		return "-"
	}
	w := strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, words[0])
	if len(w) > 40 {
		w = w[:40]
	}
	return w
}

func (r *Root) containers(ctx context.Context) ([]string, error) {
	var b strings.Builder
	if err := r.Exec(ctx, &b, binDocker, "ps", "-a", "--filter", "label=com.docker.compose.project="+r.Project(), "--format", "{{.Names}}"); err != nil {
		return nil, fmt.Errorf("docker ps: %w", err)
	}
	var names []string
	for _, n := range strings.Fields(b.String()) {
		names = append(names, n)
	}
	return names, nil
}

func (r *Root) checkContainer(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	names, err := r.containers(ctx)
	if err != nil {
		return err
	}
	for _, n := range names {
		if n == name {
			return nil
		}
	}
	return fmt.Errorf("%s is not an Amastan container (see containers)", name)
}

func (r *Root) run(ctx context.Context, a Action, arg string, out io.Writer) error {
	x := func(name string, args ...string) error { return r.Exec(ctx, out, name, args...) }
	section := func(title string) { fmt.Fprintf(out, "== %s\n", title) }
	switch a.Name {
	case "status":
		return x(binAmastan, "status")
	case "containers":
		return x(binDocker, "ps", "-a", "--filter", "label=com.docker.compose.project="+r.Project(),
			"--format", "table {{.Names}}\t{{.Status}}\t{{.Image}}")
	case "logs":
		return x(binDocker, "logs", "--tail", "300", "--timestamps", arg)
	case "journal":
		return x(binJournalctl, "-u", arg, "-n", "300", "--no-pager", "-o", "short-iso")
	case "resources":
		section("disk")
		if err := x(binDf, "-h", "-x", "tmpfs", "-x", "devtmpfs", "-x", "overlay", "-x", "squashfs"); err != nil {
			return err
		}
		section("memory (MiB)")
		if err := x(binFree, "-m"); err != nil {
			return err
		}
		section("uptime and load")
		return x(binUptime)
	case "network":
		section("addresses")
		if err := x(binIP, "-br", "address"); err != nil {
			return err
		}
		section("routes")
		if err := x(binIP, "route"); err != nil {
			return err
		}
		section("listening TCP")
		return x(binSS, "-tln")
	case "audit":
		lines, err := r.AuditTail(40)
		if err != nil {
			return err
		}
		for _, l := range lines {
			fmt.Fprintln(out, l)
		}
		return nil
	case "selftest":
		return x(binAmastan, "selftest")
	case "restart":
		return x(binDocker, "restart", arg)
	case "restart-stack":
		if err := x(binSystemctl, priv.ResetFailedBeforeDeliberateStackRestartArgs()...); err != nil {
			return err
		}
		return x(binSystemctl, "restart", "amastan-stack.service")
	case "envoy-accept-subnets":
		// Validate checked the value with runtime-set's rules; amastan-priv checks it again before writing.
		value := arg
		if arg == EnvoyAcceptClear {
			value = ""
		}
		if err := x(binAmastanPriv, "runtime-set", priv.EnvoyAcceptAttachedSubnetsKey+"="+value); err != nil {
			return err
		}
		// Then exactly what restart-stack runs.
		restart, _ := Lookup("restart-stack")
		return r.run(ctx, restart, "", out)
	case "change-mgmt-address":
		return x(binAmastanPriv, "change-mgmt-address", arg)
	case "change-data-address":
		return x(binAmastanPriv, "change-data-address", arg)
	}
	return fmt.Errorf("action %s not implemented", a.Name)
}
