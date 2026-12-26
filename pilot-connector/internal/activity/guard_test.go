package activity

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Static guards (CTO RULING W7 AS PLAN, Q1): HN-T05, HN-T06, the ETW source guard, and the
// frozen-baseline points of design §3.9 that a static check can hold. Each check is a function of
// a folder, so the mutation proof (reports/w7-as-04-agent-core.md) runs it on a mutated copy.

// moduleRoot is pilot-connector/, from internal/activity.
func moduleRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// sources lists the non-test Go files under dir (recursively when deep).
func sources(t *testing.T, dir string, deep bool) []string {
	t.Helper()
	var out []string
	walk := func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir && (!deep || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			out = append(out, path)
		}
		return nil
	}
	if err := filepath.WalkDir(dir, walk); err != nil {
		t.Fatal(err)
	}
	return out
}

func importsOf(t *testing.T, files []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	fs := token.NewFileSet()
	for _, f := range files {
		af, err := parser.ParseFile(fs, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			out[p] = f
		}
	}
	return out
}

func read(t *testing.T, f string) string {
	t.Helper()
	raw, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

const mod = "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/"

// hn05Violations: HN-T05. No call that reads what a person types, sees or copies, and no field that
// would carry a command line, a window title, a URL or file content.
func hn05Violations(t *testing.T, dir string) []string {
	return hn05Files(t, sources(t, dir, true))
}

func hn05Files(t *testing.T, files []string) []string {
	var bad []string
	apis := []string{"SetWindowsHookEx", "GetWindowText", "GetForegroundWindow", "BitBlt", "PrintWindow",
		"OpenClipboard", "GetClipboardData", "ReadProcessMemory", "NtQueryInformationProcess"}
	fields := []string{`json:"command_line`, `json:"title`, `json:"url`, `json:"content`, `json:"cmdline`, `json:"window`}
	for _, f := range files {
		src := read(t, f)
		for _, a := range apis {
			if strings.Contains(src, a) {
				bad = append(bad, filepath.Base(f)+": "+a)
			}
		}
		for _, fl := range fields {
			if strings.Contains(src, fl) {
				bad = append(bad, filepath.Base(f)+": "+fl)
			}
		}
	}
	return bad
}

func TestHonestyNoForbiddenCallsOrFields(t *testing.T) {
	if bad := hn05Violations(t, "."); len(bad) > 0 {
		t.Fatalf("HN-T05: %v", bad)
	}
	// The wire types live in domain/activity.go: the same rule applies there. (Other domain files
	// are not the sensor's: an RBI launch URL or a DLP content_hit is not an activity field.)
	if bad := hn05Files(t, []string{filepath.Join(moduleRoot(t), "internal", "domain", "activity.go")}); len(bad) > 0 {
		t.Fatalf("HN-T05 (domain): %v", bad)
	}
}

// hn06Violations: HN-T06. The sensor never scans file content: it does not import the DLP content
// scanner (or the DLP engine that calls it).
func hn06Violations(t *testing.T, dir string) []string {
	var bad []string
	for p, f := range importsOf(t, sources(t, dir, true)) {
		if strings.HasPrefix(p, mod+"dlp") || strings.HasPrefix(p, mod+"engine/dlp") {
			bad = append(bad, filepath.Base(f)+" imports "+p)
		}
	}
	return bad
}

func TestHonestyNoContentScan(t *testing.T) {
	if bad := hn06Violations(t, "."); len(bad) > 0 {
		t.Fatalf("HN-T06: %v", bad)
	}
}

// etwViolations: the ETW source guard. Trace sessions are started only in
// internal/activity/etw_windows.go (AS-5), and a source is started only by the sensor's gate
// (sensor.go), never anywhere else.
func etwViolations(t *testing.T, root string) []string {
	var bad []string
	apis := []string{"StartTraceW", "StartTrace(", "EnableTraceEx", "OpenTraceW", "OpenTrace(", "ProcessTrace", "ControlTraceW", "tdh.dll", "TdhGetEventInformation"}
	allowed := filepath.Join(root, "internal", "activity", "etw_windows.go")
	for _, f := range sources(t, root, true) {
		if f == allowed {
			continue
		}
		src := read(t, f)
		for _, a := range apis {
			if strings.Contains(src, a) {
				rel, _ := filepath.Rel(root, f)
				bad = append(bad, rel+": "+a)
			}
		}
	}
	for _, f := range sources(t, filepath.Join(root, "internal", "activity"), false) {
		if filepath.Base(f) == "sensor.go" {
			continue
		}
		if strings.Contains(read(t, f), ".Start(") {
			bad = append(bad, filepath.Base(f)+": starts a source outside the gate")
		}
	}
	return bad
}

func TestETWStartsOnlyThroughTheGate(t *testing.T) {
	if bad := etwViolations(t, moduleRoot(t)); len(bad) > 0 {
		t.Fatalf("ETW source guard: %v", bad)
	}
}

// --- Frozen-baseline points (design §3.9) that hold statically ------------------------------------

// importViolations: the sensor imports none of the given packages.
func importViolations(t *testing.T, dir string, forbidden ...string) []string {
	var bad []string
	for p, f := range importsOf(t, sources(t, dir, true)) {
		for _, fb := range forbidden {
			if p == fb || strings.HasPrefix(p, fb+"/") {
				bad = append(bad, filepath.Base(f)+" imports "+p)
			}
		}
	}
	return bad
}

// §3.9 "Proxy mode direct, gateway on data :80": the sensor changes no network code.
func TestBaselineProxyDirectSensorTouchesNoProxyCode(t *testing.T) {
	if bad := importViolations(t, ".", mod+"engine/network", mod+"pac", mod+"engine/browser", "golang.org/x/net/proxy"); len(bad) > 0 {
		t.Fatal(bad)
	}
}

// §3.9 "PAC removed, no labDirectProxy": neither name exists anywhere in the agent's code.
func baselinePACViolations(t *testing.T, root string) []string {
	var bad []string
	names := []string{"lab" + "DirectProxy", "Apply" + "PACForCurrentUser"}
	for _, f := range sources(t, root, true) {
		src := read(t, f)
		for _, n := range names {
			if strings.Contains(src, n) {
				rel, _ := filepath.Rel(root, f)
				bad = append(bad, rel+": "+n)
			}
		}
	}
	return bad
}

func TestBaselineNoPACNoLabDirectProxy(t *testing.T) {
	if bad := baselinePACViolations(t, moduleRoot(t)); len(bad) > 0 {
		t.Fatal(bad)
	}
}

// §3.9 "Tray uses the pipe payload only": the sensor reads no registry.
func TestBaselineSensorReadsNoRegistry(t *testing.T) {
	if bad := importViolations(t, ".", "golang.org/x/sys/windows/registry"); len(bad) > 0 {
		t.Fatal(bad)
	}
	for _, f := range sources(t, ".", true) {
		if strings.Contains(read(t, f), "RegOpenKey") || strings.Contains(read(t, f), "RegQueryValue") {
			t.Fatalf("%s reads the registry", f)
		}
	}
}

// §3.9 "Token persistence across CA updates": no identity-store or CA change; the spool key is the
// device spool key, never derived from the token (see also TestRowsFlushWithTheCurrentTokenAfterARenewal).
func TestBaselineSensorTouchesNoIdentityOrCA(t *testing.T) {
	if bad := importViolations(t, ".", mod+"identity", mod+"ca", mod+"pin", mod+"engine/trust", mod+"state"); len(bad) > 0 {
		t.Fatal(bad)
	}
}

// §3.9 "Isolated needs two NICs": the sensor changes nothing in network or firewall setup.
func TestBaselineIsolatedSensorTouchesNoNetworkSetup(t *testing.T) {
	if bad := importViolations(t, ".", mod+"engine/network", mod+"engine/firewall", mod+"engine/dns", mod+"platform"); len(bad) > 0 {
		t.Fatal(bad)
	}
}

// §3.9 "Same-hostname re-enrol replaces the live row; Archive does not PurgeState": the sensor
// does not touch enrolment or the service's state files.
func TestBaselineSensorTouchesNoEnrolment(t *testing.T) {
	if bad := importViolations(t, ".", mod+"session", mod+"agent", mod+"installmanifest", mod+"controlplane"); len(bad) > 0 {
		t.Fatal(bad)
	}
}
