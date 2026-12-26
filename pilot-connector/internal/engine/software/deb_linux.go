//go:build linux

package software

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L6, parity row 14: the software catalogue as .deb packages. The checks are the Windows
// enforcer's (box-key signature and F-115 counter before the download and again before the
// install, no signed installer args, sha256), plus: the file is a Debian package of the name the
// catalogue id stands for, it is fetched only over the pinned control plane (the device token
// never goes anywhere else), and apt-get runs non-interactive in a transient systemd unit: the
// agent's own unit (ProtectSystem=strict, CAP_NET_ADMIN only) cannot install a package, and an
// update of the agent itself must outlive the service's restart.

const (
	systemdRunTool = "/usr/bin/systemd-run"
	aptGetTool     = "/usr/bin/apt-get"
	dpkgDebTool    = "/usr/bin/dpkg-deb"
	dpkgQueryTool  = "/usr/bin/dpkg-query"

	// installTimeout bounds one apt-get run (Windows: msiexec 10 min; apt also resolves Depends).
	installTimeout = 20 * time.Minute
)

// debPackages: the catalogue ids this agent installs on Linux and the Debian package names each
// may carry. Anything else, and a row whose signed URL names no .deb, is refused
// (no_deb_for_linux) before it is fetched.
var debPackages = map[string][]string{
	"chrome":  {"google-chrome-stable"},
	"firefox": {"firefox", "firefox-esr"},
	"brave":   {"brave-browser"},
}

// DebHost is what the .deb code touches on the machine; tests replace it.
type DebHost struct {
	// Run runs a tool by absolute path and returns its combined output.
	Run   func(ctx context.Context, name string, args ...string) ([]byte, error)
	Sleep func(time.Duration)
	Now   func() time.Time
}

func realDebHost() DebHost {
	return DebHost{Run: runDebTool, Sleep: time.Sleep, Now: time.Now}
}

func runDebTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s: %w", filepath.Base(name), err)
	}
	return out, nil
}

// DebEnforcer is the Linux software enforcer (ports.SoftwareEnforcer) and the agent's updater.
type DebEnforcer struct {
	// Live is the live control-plane client; packages come only from its pinned https origin.
	Live func() *controlplane.Client
	// Pin loads the appliance pin (as Enforcer.Pin).
	Pin        func() (pin.Pin, error)
	WorkDir    string
	OnProgress ProgressFunc
	Host       DebHost

	mu        sync.Mutex
	selfCodes []string
	failed    map[string]error // sha256 of an agent package apt-get could not install (this process)
}

// NewDebEnforcer is the enforcer the Linux service uses.
func NewDebEnforcer(live func() *controlplane.Client, pinFn func() (pin.Pin, error)) *DebEnforcer {
	return &DebEnforcer{Live: live, Pin: pinFn, Host: realDebHost()}
}

func (e *DebEnforcer) workDir() string {
	if e.WorkDir != "" {
		return e.WorkDir
	}
	return filepath.Join(state.Dir(), "software-packages")
}

func (e *DebEnforcer) progress(phase string, percent int, n, total int64) {
	if e.OnProgress != nil {
		e.OnProgress(phase, percent, n, total)
	}
}

func refusal(id, reason string, detail string) error {
	return &pin.Refusal{Code: "software:" + id + ":" + reason, Reason: detail}
}

// ObserveInstalled lists the installed catalogue browsers from dpkg (Windows: the Uninstall keys).
// A failed dpkg-query is an error, never "nothing installed".
func (e *DebEnforcer) ObserveInstalled(ctx context.Context) ([]domain.InstalledBrowser, error) {
	out, err := e.Host.Run(ctx, dpkgQueryTool, "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n")
	if err != nil {
		return nil, err
	}
	byPkg := map[string]string{}
	for id, names := range debPackages {
		for _, n := range names {
			byPkg[n] = id
		}
	}
	seen := map[string]bool{}
	var list []domain.InstalledBrowser
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			continue
		}
		id, ok := byPkg[f[0]]
		if !ok || !strings.HasPrefix(f[1], "ii") || seen[id] {
			continue
		}
		seen[id] = true
		list = append(list, domain.InstalledBrowser{ID: id, Version: strings.TrimSpace(f[2])})
	}
	return list, nil
}

// Install fetches, checks and installs one catalogue .deb. Every failure is a refusal whose code
// (software:<id>:<reason>) the ack carries. A failed check never reaches apt-get.
func (e *DebEnforcer) Install(ctx context.Context, pkg domain.SoftwareBrowser, deviceToken string) error {
	id := strings.ToLower(strings.TrimSpace(pkg.ID))
	if id == "" {
		return nil
	}
	if id == SelfPackage {
		return e.UpdateSelf(ctx, pkg, deviceToken)
	}
	names, ok := debPackages[id]
	if !ok {
		return refusal(id, "no_deb_for_linux", "no Debian package for this catalogue item")
	}
	if strings.TrimSpace(pkg.URL) == "" || strings.TrimSpace(pkg.SHA256) == "" {
		return refusal(id, "incomplete_entry", "package entry without url or sha256")
	}
	if err := e.verify(pkg); err != nil {
		return err
	}
	// Round 3 (pack review P2): a Linux row names its .deb in the signed URL; any other row is
	// refused here, before it is fetched with the device token. Since W7 row 14 the OS-bound
	// signature (verify above) is the check; this stays as a second line.
	if !namesADeb(pkg.URL) {
		return refusal(id, "no_deb_for_linux", "the appliance offers this item as a Windows installer (its signed URL names no .deb); nothing was downloaded")
	}
	path, err := e.fetch(ctx, id, pkg, deviceToken, false)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	debPkg, _, err := e.checkDeb(ctx, id, path, names)
	if err != nil {
		return err
	}
	// Before the install: checked again against the pin as it is now (as on Windows).
	if err := e.verify(pkg); err != nil {
		return err
	}
	e.progress("install", 100, 0, 0)
	unit := "amastan-agent-install-" + id
	if out, err := e.apt(ctx, unit, "install "+id, path); err != nil {
		return refusal(id, "install_failed", fmt.Sprintf("apt-get could not install %s (%v %s); see journalctl -u %s", debPkg, err, tail(out), unit))
	}
	if st, _ := e.dpkgStatus(ctx, debPkg); !strings.HasPrefix(st, "ii") {
		return refusal(id, "not_installed_after_apt", fmt.Sprintf("apt-get finished but dpkg does not list %s as installed (%q)", debPkg, st))
	}
	e.progress("done", 100, 0, 0)
	return nil
}

// namesADeb: the signed URL's path ends in .deb.
func namesADeb(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && strings.HasSuffix(strings.ToLower(u.Path), ".deb")
}

// linuxDeb is what this enforcer installs.
var linuxDeb = pin.Platform{OS: "linux", Format: "deb", Arch: runtime.GOARCH}

// verify is the Windows check (box-key signature, no signed args, F-115 counter) under the
// OS-bound form only, bound to linux/deb/this architecture (W7 row 14): no older form is accepted.
func (e *DebEnforcer) verify(pkg domain.SoftwareBrowser) error {
	return (&Enforcer{Pin: e.Pin, platform: linuxDeb, osBoundOnly: true}).verify(pkg)
}

// checkDeb refuses a file that is not a Debian package, or not one of the expected names. It
// returns the package's control Package and Version. The file is removed on refusal.
func (e *DebEnforcer) checkDeb(ctx context.Context, id, path string, names []string) (string, string, error) {
	fail := func(reason, detail string) (string, string, error) {
		_ = os.Remove(path)
		return "", "", refusal(id, reason, detail)
	}
	head := make([]byte, 24)
	fh, err := os.Open(path)
	if err != nil {
		return fail("not_a_deb", err.Error())
	}
	n, _ := fh.Read(head)
	fh.Close()
	if n < 24 || !bytes.Equal(head[:8], []byte("!<arch>\n")) || !bytes.HasPrefix(head[8:], []byte("debian-binary")) {
		return fail("not_a_deb", "the file is not a Debian package")
	}
	out, err := e.Host.Run(ctx, dpkgDebTool, "--field", path, "Package", "Version")
	if err != nil {
		return fail("not_a_deb", "dpkg-deb cannot read it: "+err.Error())
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	got := fields["Package"]
	for _, want := range names {
		if got == want {
			return got, fields["Version"], nil
		}
	}
	return fail("wrong_package", fmt.Sprintf("the .deb is package %q, want %s", got, strings.Join(names, " or ")))
}

// apt runs apt-get install on the verified file in a transient unit and waits for it.
func (e *DebEnforcer) apt(ctx context.Context, unit, what, path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, installTimeout+time.Minute)
	defer cancel()
	return e.Host.Run(ctx, systemdRunTool,
		"--unit="+unit,
		"--description=Amastan agent: "+what,
		"--wait", "--collect", "--quiet",
		"--service-type=exec",
		fmt.Sprintf("--property=RuntimeMaxSec=%d", int(installTimeout.Seconds())),
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		aptGetTool, "install", "-y", "-q",
		"-o", "DPkg::Lock::Timeout=120",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
		path)
}

// dpkgStatus is "<status-abbrev>\t<version>" for one package ("" when not known).
func (e *DebEnforcer) dpkgStatus(ctx context.Context, name string) (string, string) {
	out, err := e.Host.Run(ctx, dpkgQueryTool, "-W", "-f=${db:Status-Abbrev}\t${Version}\n", name)
	if err != nil {
		return "", ""
	}
	st, ver, _ := strings.Cut(strings.TrimSpace(string(out)), "\t")
	if st == "" {
		st = strings.TrimSpace(string(out))
	}
	return strings.TrimRight(st, " ") + " ", strings.TrimSpace(ver)
}

func tail(out []byte) string {
	s := strings.TrimSpace(string(out))
	if len(s) > 300 {
		s = "…" + s[len(s)-300:]
	}
	return s
}

func isCtxErr(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled)
}
