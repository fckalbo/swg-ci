package status

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// W9 Goblin hold bell (RULINGS (CTO) W9 GOBLIN HOLD DESIGN NOTE): `amastan status` shows the hold
// amastan-stack-up recorded in <root>/config/goblin/session-bridge-hold.json, as a hold that was
// recorded (never as the certain cause now); no file is "no hold recorded"; a file it cannot read or
// parse is "hold file unreadable (<path>)", never "no hold".

// FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1: a shipped box gives the customer no shell. The line's
// customer part names no docker, systemctl or journalctl and no "stack"; the detail and the commands
// come only after the plain label "For Amastan support (support access, console menu 4):".

const (
	holdSince   = "2026-12-25T09:41:07Z"
	holdSteps   = "restart the appliance; the start then makes the session bridge again. If safe browsing is still off after the restart, contact Amastan support"
	holdSupport = "stop the containers that use it (docker stop goblin-sess-7f3a), then restart the services (systemctl restart amastan-stack)"
	holdDetail  = "the session bridge goblin-sessions still has ICC on and other containers use it (goblin-sess-7f3a)"
	holdLabel   = "For Amastan support (support access, console menu 4): "
)

var shellWords = regexp.MustCompile(`(?i)docker|systemctl|journalctl|\bstack\b`)

// customerPart asserts the line has one support label, nothing shell-like before it, and returns
// what comes before it.
func customerPart(t *testing.T, line string) string {
	t.Helper()
	if strings.Count(line, holdLabel) != 1 {
		t.Fatalf("want one support label in %q", line)
	}
	customer, support, _ := strings.Cut(line, holdLabel)
	if shellWords.MatchString(customer) {
		t.Fatalf("a customer step names a shell command or the stack: %q", customer)
	}
	if support != holdDetail+". "+holdSupport {
		t.Fatalf("support part %q", support)
	}
	return customer
}

var holdPath = filepath.Join("/project", "config", "goblin", "session-bridge-hold.json")

func holdDoc(edit func(map[string]any)) []byte {
	doc := map[string]any{
		"held":          true,
		"reason":        "bridge_in_use",
		"detail":        holdDetail,
		"since":         holdSince,
		"release":       "r1.1.0",
		"admin_steps":   holdSteps,
		"support_steps": holdSupport,
		"own_stop":      "stopped",
	}
	if edit != nil {
		edit(doc)
	}
	data, _ := json.Marshal(doc)
	return data
}

// collectWithHold stubs the hold read (ReadHold: the no-follow, owner and mode checked read).
func collectWithHold(read func(string) ([]byte, error)) Report {
	return Collect("/project", "/state", Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) { return nil, "" },
		Exec:           func(string, ...string) ([]byte, error) { return nil, errors.New("no docker") },
		ReadFile:       func(string) ([]byte, error) { return nil, fs.ErrNotExist },
		ReadHold: func(path string) ([]byte, error) {
			if path == holdPath {
				return read(path)
			}
			return nil, fs.ErrNotExist
		},
		Statfs: func(string) (float64, error) { return 0, errors.New("no statfs") },
		NumCPU: func() int { return 1 },
		Now:    func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) },
	})
}

// grok review (W9 HOLD-BELL; CTO: one round). P2: the cleared marker {"held":false} the start writes when
// it cannot remove a hold is no hold; P2: only root's file (goblinHoldOwnerUID, 0 in production), with no
// group or other write, is trusted; P3: the read follows no symlink and wants a regular file; P3: a
// customer step naming a shell command gives the support step.

const supportStep = "contact Amastan support; safe browsing stays off until Amastan support fixes it"

func TestSafeBrowsingHoldOwnerIsRoot(t *testing.T) {
	if goblinHoldOwnerUID != 0 {
		t.Fatalf("goblinHoldOwnerUID = %d, want 0 (root, the writer)", goblinHoldOwnerUID)
	}
}

func TestSafeBrowsingClearedMarkerIsNoHold(t *testing.T) {
	report := collectWithHold(func(string) ([]byte, error) { return []byte("{\"held\":false}\n"), nil })
	if got := safeBrowsingLine(t, report); got != "Safe browsing: no hold recorded" {
		t.Fatalf("got %q", got)
	}
	report = collectWithHold(func(string) ([]byte, error) { return []byte(`{"held":false,"reason":"bridge_in_use"}`), nil })
	if got := safeBrowsingLine(t, report); got != "Safe browsing: hold file unreadable ("+holdPath+")" {
		t.Fatalf("held false beside more keys: got %q", got)
	}
}

func TestSafeBrowsingShellWordsInTheCustomerStepGiveTheSupportStep(t *testing.T) {
	for _, steps := range []string{"run docker ps", "systemctl restart x", "read journalctl", "restart the Stack"} {
		report := collectWithHold(func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["admin_steps"] = steps }), nil
		})
		got := safeBrowsingLine(t, report)
		customer := customerPart(t, got)
		if !strings.Contains(customer, "To fix: "+supportStep+". ") || strings.Contains(got, steps) {
			t.Fatalf("%q: got %q", steps, got)
		}
	}
}

// The real read: a file under a temporary root, owned by this test's user (goblinHoldOwnerUID patched).
func realHoldLine(t *testing.T, setup func(file string)) string {
	t.Helper()
	old := goblinHoldOwnerUID
	goblinHoldOwnerUID = uint32(os.Getuid())
	t.Cleanup(func() { goblinHoldOwnerUID = old })
	root := t.TempDir()
	dir := filepath.Join(root, "config", "goblin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	setup(filepath.Join(dir, "session-bridge-hold.json"))
	deps := Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) { return nil, "" },
		Exec:           func(string, ...string) ([]byte, error) { return nil, errors.New("no docker") },
		ReadFile:       func(string) ([]byte, error) { return nil, fs.ErrNotExist },
		Statfs:         func(string) (float64, error) { return 0, errors.New("no statfs") },
		NumCPU:         func() int { return 1 },
		Now:            time.Now,
	}
	return safeBrowsingLine(t, Collect(root, filepath.Join(root, "state"), deps))
}

func writeHold(t *testing.T, file string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(file, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, mode); err != nil {
		t.Fatal(err)
	}
}

func TestSafeBrowsingRealReadTrustsOnlyTheOwnersPlainFile(t *testing.T) {
	ok := realHoldLine(t, func(file string) { writeHold(t, file, holdDoc(nil), 0o644) })
	if !strings.HasPrefix(ok, "Safe browsing: a hold was recorded at "+holdSince) {
		t.Fatalf("0644, owner: got %q", ok)
	}
	cleared := realHoldLine(t, func(file string) { writeHold(t, file, []byte("{\"held\":false}\n"), 0o644) })
	if cleared != "Safe browsing: no hold recorded" {
		t.Fatalf("cleared marker: got %q", cleared)
	}
	unreadable := "Safe browsing: hold file unreadable ("
	cases := map[string]func(file string){
		"group write": func(file string) { writeHold(t, file, holdDoc(nil), 0o664) },
		"other write": func(file string) { writeHold(t, file, holdDoc(nil), 0o646) },
		"symlink": func(file string) {
			target := filepath.Join(filepath.Dir(file), "elsewhere.json")
			writeHold(t, target, holdDoc(nil), 0o644)
			if err := os.Symlink(target, file); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(file string) {
			if err := os.Mkdir(file, 0o755); err != nil {
				t.Fatal(err)
			}
		},
		"oversized": func(file string) {
			writeHold(t, file, append(holdDoc(nil), []byte(strings.Repeat(" ", GoblinHoldMaxBytes))...), 0o644)
		},
	}
	for name, setup := range cases {
		if got := realHoldLine(t, setup); !strings.HasPrefix(got, unreadable) {
			t.Fatalf("%s: got %q", name, got)
		}
	}
	// Another owner: the expected one is not this test's user.
	old := goblinHoldOwnerUID
	t.Cleanup(func() { goblinHoldOwnerUID = old })
	root := t.TempDir()
	dir := filepath.Join(root, "config", "goblin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeHold(t, filepath.Join(dir, "session-bridge-hold.json"), holdDoc(func(d map[string]any) { d["own_stop"] = "stop_failed" }), 0o644)
	goblinHoldOwnerUID = uint32(os.Getuid()) + 1
	deps := Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) { return nil, "" },
		Exec:           func(string, ...string) ([]byte, error) { return nil, errors.New("no docker") },
		ReadFile:       func(string) ([]byte, error) { return nil, fs.ErrNotExist },
		Statfs:         func(string) (float64, error) { return 0, errors.New("no statfs") },
		NumCPU:         func() int { return 1 },
		Now:            time.Now,
	}
	if got := safeBrowsingLine(t, Collect(root, filepath.Join(root, "state"), deps)); !strings.HasPrefix(got, unreadable) {
		t.Fatalf("another owner: got %q", got)
	}
}

func safeBrowsingLine(t *testing.T, report Report) string {
	t.Helper()
	for _, line := range strings.Split(Human(report), "\n") {
		if strings.HasPrefix(line, "Safe browsing:") {
			return line
		}
	}
	t.Fatalf("no Safe browsing line in:\n%s", Human(report))
	return ""
}

func TestSafeBrowsingShowsARecordedHold(t *testing.T) {
	report := collectWithHold(func(string) ([]byte, error) { return holdDoc(nil), nil })
	want := "Safe browsing: a hold was recorded at " + holdSince + " (own Goblin stop: stopped). To fix: " + holdSteps +
		". " + holdLabel + holdDetail + ". " + holdSupport
	got := safeBrowsingLine(t, report)
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	customerPart(t, got)
	if report.SafeBrowsing.Status != FieldOK {
		t.Fatalf("status = %q", report.SafeBrowsing.Status)
	}
}

// RULING (CTO) W9 HOLD-BELL OWN_STOP: the line shows own_stop; when the hold could not stop this
// stack's own Goblin (exactly stop_failed, list_failed, project_unknown) it says the old safe browser may
// still be running. RULING 1: the customer part never names a shell command.
func TestSafeBrowsingShowsTheOwnStop(t *testing.T) {
	for _, own := range []string{"stopped", "none_running"} {
		report := collectWithHold(func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["own_stop"] = own }), nil
		})
		got := safeBrowsingLine(t, report)
		customer := customerPart(t, got)
		if !strings.Contains(customer, "(own Goblin stop: "+own+")") || strings.Contains(got, "may still be running") {
			t.Fatalf("%s: got %q", own, got)
		}
	}
	for _, own := range []string{"stop_failed", "list_failed", "project_unknown"} {
		report := collectWithHold(func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["own_stop"] = own }), nil
		})
		got := safeBrowsingLine(t, report)
		want := "Safe browsing: a hold was recorded at " + holdSince +
			", but the old safe browser could not be stopped and may still be running (own Goblin stop: " + own + "). To fix: " +
			holdSteps + ". " + holdLabel + holdDetail + ". " + holdSupport
		if got != want {
			t.Fatalf("%s: got  %q\nwant %q", own, got, want)
		}
		customerPart(t, got)
	}
}

func TestSafeBrowsingWithoutAFileSaysNoHoldRecorded(t *testing.T) {
	report := collectWithHold(func(string) ([]byte, error) { return nil, fs.ErrNotExist })
	if got := safeBrowsingLine(t, report); got != "Safe browsing: no hold recorded" {
		t.Fatalf("got %q", got)
	}
}

func TestSafeBrowsingUnreadableOrMalformedIsNeverNoHold(t *testing.T) {
	cases := map[string]func(string) ([]byte, error){
		"permission":     func(string) ([]byte, error) { return nil, fs.ErrPermission },
		"not json":       func(string) ([]byte, error) { return []byte("{not json"), nil },
		"empty":          func(string) ([]byte, error) { return []byte{}, nil },
		"a list":         func(string) ([]byte, error) { return []byte("[" + string(holdDoc(nil)) + "]"), nil },
		"held false":     func(string) ([]byte, error) { return holdDoc(func(d map[string]any) { d["held"] = false }), nil },
		"held string":    func(string) ([]byte, error) { return holdDoc(func(d map[string]any) { d["held"] = "true" }), nil },
		"unknown reason": func(string) ([]byte, error) { return holdDoc(func(d map[string]any) { d["reason"] = "whatever" }), nil },
		"missing steps":  func(string) ([]byte, error) { return holdDoc(func(d map[string]any) { delete(d, "admin_steps") }), nil },
		"extra key":      func(string) ([]byte, error) { return holdDoc(func(d map[string]any) { d["control"] = "stop" }), nil },
		"since not utc": func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["since"] = "2026-12-25T09:41:07+01:00" }), nil
		},
		"escape in text": func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["detail"] = "x\x1b[2Jy" }), nil
		},
		"oversized": func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["detail"] = strings.Repeat("x", 5000) }), nil
		},
		"trailing data": func(string) ([]byte, error) { return append(holdDoc(nil), []byte(`{"held":true}`)...), nil },
		"own_stop unknown": func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["own_stop"] = "maybe" }), nil
		},
		"own_stop missing": func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { delete(d, "own_stop") }), nil
		},
		"support_steps missing": func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { delete(d, "support_steps") }), nil
		},
		"support_steps empty": func(string) ([]byte, error) {
			return holdDoc(func(d map[string]any) { d["support_steps"] = " " }), nil
		},
	}
	want := "Safe browsing: hold file unreadable (" + holdPath + ")"
	for name, read := range cases {
		t.Run(name, func(t *testing.T) {
			report := collectWithHold(read)
			got := safeBrowsingLine(t, report)
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			if report.SafeBrowsing.Status == FieldOK {
				t.Fatalf("an unreadable hold file must not be ok: %+v", report.SafeBrowsing)
			}
		})
	}
}

// The real file under the root, read from disk (no Docker: Exec is stubbed).
func TestSafeBrowsingReadsTheHoldFileUnderTheRoot(t *testing.T) {
	old := goblinHoldOwnerUID
	goblinHoldOwnerUID = uint32(os.Getuid()) // the file is this test's user's (production: root)
	t.Cleanup(func() { goblinHoldOwnerUID = old })
	root := t.TempDir()
	dir := filepath.Join(root, "config", "goblin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "session-bridge-hold.json")
	deps := Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) { return nil, "" },
		Exec:           func(string, ...string) ([]byte, error) { return nil, errors.New("no docker") },
		ReadFile:       os.ReadFile,
		Statfs:         func(string) (float64, error) { return 0, errors.New("no statfs") },
		NumCPU:         func() int { return 1 },
		Now:            time.Now,
	}
	if got := safeBrowsingLine(t, Collect(root, filepath.Join(root, "state"), deps)); got != "Safe browsing: no hold recorded" {
		t.Fatalf("absent: got %q", got)
	}
	writeHold(t, file, holdDoc(nil), 0o644)
	got := safeBrowsingLine(t, Collect(root, filepath.Join(root, "state"), deps))
	if !strings.HasPrefix(got, "Safe browsing: a hold was recorded at "+holdSince+" (own Goblin stop: stopped). To fix: ") {
		t.Fatalf("held: got %q", got)
	}
	customerPart(t, got)
}
