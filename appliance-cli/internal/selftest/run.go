package selftest

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RunOptions selects what RunAppliance checks and where it stores the report.
type RunOptions struct {
	Root     string // install root (default DefaultInstallRoot)
	StateDir string // where last.json goes (default DefaultStateDir)
	Sidecar  string // sidecar container for the in-app probe (default from the install)
	NoSave   bool
}

// DefaultStateDir is where `amastan selftest` keeps last.json: the appliance
// path when running as root, else a directory inside the install root.
func DefaultStateDir(root string) string {
	if RunningAsRoot() {
		return "/var/lib/amastan/selftest"
	}
	return filepath.Join(root, "var", "selftest")
}

// RunAppliance runs every self-test check exactly as `amastan selftest` does and
// saves the report unless NoSave is set. The console and Setup call this, so the
// operator sees the same result there as on the command line. The error is only
// about saving; the report is always complete.
func RunAppliance(opts RunOptions) (Report, error) {
	root := strings.TrimSpace(opts.Root)
	if root == "" {
		root = DefaultInstallRoot()
	}
	sidecar := strings.TrimSpace(opts.Sidecar)
	if sidecar == "" {
		sidecar = DefaultSidecarContainer(root)
	}
	env, _ := LoadRuntimeEnv(RuntimeEnvPaths(root))
	layout := firstNonEmptyStr(env["SWG_LAYOUT"], os.Getenv("SWG_LAYOUT"), "ha")
	project, _ := ResolveOperability(root)
	r := NewRunner(project, firstNonEmptyStr(env["SWG_MGMT_IP"], os.Getenv("SWG_MGMT_IP")),
		firstNonEmptyStr(env["SWG_DATA_IP"], os.Getenv("SWG_DATA_IP")))
	r.AdminUIScheme = firstNonEmptyStr(env["ADMIN_UI_SCHEME"], os.Getenv("ADMIN_UI_SCHEME"), "https")
	r.AdminUICACert = filepath.Join(root, "certs", "ca.crt")
	r.AdminUICert = filepath.Join(root, "certs", "admin-ui", "admin-ui.crt")

	start := time.Now()
	checks := append(r.HostChecks(), r.Probe(sidecar)...)
	rep := Report{Version: 1, StartedAt: start.UTC(), DurationMs: time.Since(start).Milliseconds(), Layout: layout}
	rep.Summary = Summarize(checks)
	rep.Checks = checks
	if opts.NoSave {
		return rep, nil
	}
	dir := strings.TrimSpace(opts.StateDir)
	if dir == "" {
		dir = DefaultStateDir(root)
	}
	return rep, Save(dir, rep)
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
