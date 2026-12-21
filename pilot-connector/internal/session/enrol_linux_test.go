//go:build linux

package session

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L4 item 6 (parity rows 3 and 23): the Windows setup shows the appliance and its check
// code, then asks for the enrolment code; on Linux enrolment was CLI only (L1). The window must
// show the same check code as the console and the Windows setup, and hand the code to L1's
// `amastan-agent enroll --code-file -` on stdin: never on a command line, never in a log.

type vectors struct {
	Raw []struct {
		CASHA256     string `json:"ca_sha256"`
		BoxKeySHA256 string `json:"box_key_sha256"`
		CheckCode    string `json:"check_code"`
	} `json:"code_vectors"`
	Anchors struct {
		CAPEM        string `json:"ca_pem"`
		BoxKeyPEM    string `json:"box_public_key_pem"`
		CASHA256     string `json:"ca_sha256"`
		BoxKeySHA256 string `json:"box_key_sha256"`
		CheckCode    string `json:"check_code"`
	} `json:"anchors"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "check-code-vectors.json"))
	if err != nil {
		t.Fatal(err) // a missing fixture fails: nothing is skipped
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Raw) < 5 || v.Anchors.CheckCode == "" {
		t.Fatalf("fixture: %v", err)
	}
	return v
}

func TestCheckCodeIsTheWindowsSetupRule(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Raw {
		got, err := CheckCode(c.CASHA256, c.BoxKeySHA256)
		if err != nil || got != c.CheckCode {
			t.Errorf("CheckCode(%s, %s) = %q, %v; want %q", c.CASHA256[:8], c.BoxKeySHA256[:8], got, err, c.CheckCode)
		}
	}
	if _, err := CheckCode("zz", v.Anchors.BoxKeySHA256); err == nil {
		t.Error("a malformed fingerprint is refused")
	}
}

// bundle writes the fixture's CA and box key and an appliance address (documentation range, never
// a lab address) the way the per-appliance package installs them.
func bundle(t *testing.T, v vectors) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"ca.crt":                 v.Anchors.CAPEM,
		"box-public-key.pem":     v.Anchors.BoxKeyPEM,
		"appliance-address.json": `{"version":1,"data_address":"192.0.2.44","management_address":"192.0.2.43"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const secretCode = "K7Q2-PLUM-9931"

func enrolHelper(t *testing.T, sys *fakeSys, dir string, lang Lang) (*Helper, *bytes.Buffer) {
	var logs bytes.Buffer
	return &Helper{Sys: sys, BundleDir: dir, Lang: lang, Log: log.New(&logs, "", 0)}, &logs
}

func noSecretAnywhere(t *testing.T, sys *fakeSys, texts ...string) {
	t.Helper()
	for _, c := range sys.all() {
		for _, a := range append([]string{c.Path}, append(c.Args, c.Env...)...) {
			if strings.Contains(a, secretCode) {
				t.Errorf("the enrolment code is on a command line: %s %v", c.Path, c.Args)
			}
		}
	}
	for _, s := range texts {
		if strings.Contains(s, secretCode) {
			t.Errorf("the enrolment code was written out: %q", s)
		}
	}
}

func TestEnrolWindowShowsTheCheckCodeAndGivesTheCodeOnStdin(t *testing.T) {
	v := loadVectors(t)
	dir := bundle(t, v)
	sys := newFakeSys()
	entries := 0
	sys.script(zenityTool, func(_ context.Context, c Cmd) (Result, error) {
		if contains(c.Args, "--entry") {
			entries++
			if entries == 1 {
				return Result{Stdout: []byte("  \n")}, nil // OK with nothing typed
			}
			return Result{Stdout: []byte(secretCode + "\n")}, nil
		}
		return Result{}, nil
	})
	sys.script(pkexecTool, func(context.Context, Cmd) (Result, error) {
		return Result{Stdout: []byte("Enrolled device_id=dev-9\n")}, nil
	})
	h, logs := enrolHelper(t, sys, dir, LangEN)
	var stderr bytes.Buffer
	if code := h.Enrol(context.Background(), &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	z := sys.ran(zenityTool)
	text := argWith(z[0], "--text=")
	for _, want := range []string{"http://192.0.2.44:8010", "Check code: " + v.Anchors.CheckCode, "Computers › Add computers"} {
		if !strings.Contains(text, want) {
			t.Errorf("the window lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "192.0.2.43") {
		t.Error("enrolment is on the data address, never the management address")
	}
	if !strings.Contains(argWith(z[1], "--text="), "Type the enrolment code, or click Cancel.") {
		t.Errorf("an empty code asks again: %q", argWith(z[1], "--text="))
	}
	// Round 3 (session review P3): the entry window shows its text as plain text, never Pango
	// markup, like the info and error windows.
	for _, c := range z {
		if contains(c.Args, "--entry") && !contains(c.Args, "--no-markup") {
			t.Errorf("the enrolment entry window takes markup: %v", c.Args)
		}
	}
	p := sys.ran(pkexecTool)
	if len(p) != 1 {
		t.Fatalf("pkexec runs %d", len(p))
	}
	if got := strings.Join(p[0].Args, " "); got != "/usr/bin/amastan-agent enroll --server http://192.0.2.44:8010 --code-file -" {
		t.Errorf("pkexec %s", got)
	}
	if string(p[0].Stdin) != secretCode+"\n" {
		t.Errorf("the code goes on stdin, got %q", p[0].Stdin)
	}
	last := z[len(z)-1]
	if !contains(last.Args, "--info") || !contains(last.Args, "--no-markup") || !strings.Contains(argWith(last, "--text="), "enrolled on the appliance at http://192.0.2.44:8010") {
		t.Errorf("final window %v", last.Args)
	}
	noSecretAnywhere(t, sys, logs.String(), stderr.String())
}

func TestEnrolFailureIsShownWithoutTheCodeAndAsksAgain(t *testing.T) {
	v := loadVectors(t)
	sys := newFakeSys()
	entries := 0
	sys.script(zenityTool, func(_ context.Context, c Cmd) (Result, error) {
		if contains(c.Args, "--entry") {
			entries++
			if entries == 1 {
				return Result{Stdout: []byte(secretCode + "\n")}, nil
			}
			return Result{Exit: 1}, nil // Cancel the second time
		}
		return Result{}, nil
	})
	// An appliance (or anything in between) that echoes the code back.
	sys.script(pkexecTool, func(context.Context, Cmd) (Result, error) {
		return Result{Exit: 1, Stderr: []byte("ERROR: enrol refused: code " + secretCode + " expired\n")}, nil
	})
	h, logs := enrolHelper(t, sys, bundle(t, v), LangEN)
	var stderr bytes.Buffer
	if code := h.Enrol(context.Background(), &stderr); code == 0 {
		t.Fatal("a refused code is not success")
	}
	var shown []string
	for _, c := range sys.ran(zenityTool) {
		shown = append(shown, argWith(c, "--text="))
	}
	all := strings.Join(shown, "\n---\n")
	if !strings.Contains(all, "Enrolment did not work") || !strings.Contains(all, "expired") || !strings.Contains(all, "The last try did not work") {
		t.Errorf("windows:\n%s", all)
	}
	if len(sys.ran(pkexecTool)) != 1 {
		t.Errorf("cancel sends nothing more: %d pkexec runs", len(sys.ran(pkexecTool)))
	}
	noSecretAnywhere(t, sys, logs.String(), stderr.String(), all)
}

func TestEnrolCancelOrNoAdministratorChangesNothing(t *testing.T) {
	v := loadVectors(t)
	sys := newFakeSys()
	sys.script(zenityTool, func(context.Context, Cmd) (Result, error) { return Result{Exit: 1}, nil })
	h, _ := enrolHelper(t, sys, bundle(t, v), LangEN)
	if code := h.Enrol(context.Background(), &bytes.Buffer{}); code == 0 || len(sys.ran(pkexecTool)) != 0 {
		t.Fatalf("cancel: exit %d, pkexec %v", code, sys.ran(pkexecTool))
	}

	sys = newFakeSys()
	sys.script(zenityTool, func(_ context.Context, c Cmd) (Result, error) {
		if contains(c.Args, "--entry") {
			return Result{Stdout: []byte(secretCode)}, nil
		}
		return Result{}, nil
	})
	sys.script(pkexecTool, func(context.Context, Cmd) (Result, error) { return Result{Exit: 126}, nil })
	h, _ = enrolHelper(t, sys, bundle(t, v), LangFR)
	if code := h.Enrol(context.Background(), &bytes.Buffer{}); code == 0 {
		t.Fatal("a dismissed password dialog is not success")
	}
	z := sys.ran(zenityTool)
	if last := argWith(z[len(z)-1], "--text="); !strings.Contains(last, "mot de passe d’administrateur") || len(sys.ran(pkexecTool)) != 1 {
		t.Errorf("not authorized: %q, pkexec %d", last, len(sys.ran(pkexecTool)))
	}
}

func TestEnrolWithoutAUsableBundleSaysWhatToDo(t *testing.T) {
	v := loadVectors(t)
	sys := newFakeSys()
	h, _ := enrolHelper(t, sys, t.TempDir(), LangEN)
	if code := h.Enrol(context.Background(), &bytes.Buffer{}); code == 0 {
		t.Fatal("generic package")
	}
	if txt := argWith(sys.ran(zenityTool)[0], "--text="); !strings.Contains(txt, "not made for a particular appliance") || !strings.Contains(txt, "--code-file") {
		t.Errorf("generic package text %q", txt)
	}

	dir := bundle(t, v)
	if err := os.Chmod(filepath.Join(dir, "box-public-key.pem"), 0o666); err != nil {
		t.Fatal(err)
	}
	sys = newFakeSys()
	h, _ = enrolHelper(t, sys, dir, LangEN)
	if code := h.Enrol(context.Background(), &bytes.Buffer{}); code == 0 {
		t.Fatal("a bundle file others can write is refused")
	}
	if txt := argWith(sys.ran(zenityTool)[0], "--text="); !strings.Contains(txt, "cannot be used") || len(sys.ran(pkexecTool)) != 0 {
		t.Errorf("bad bundle %q", txt)
	}

	sys = newFakeSys()
	sys.env = map[string]string{}
	h, _ = enrolHelper(t, sys, bundle(t, v), LangEN)
	var stderr bytes.Buffer
	if code := h.Enrol(context.Background(), &stderr); code == 0 || len(sys.ran(zenityTool)) != 0 {
		t.Fatal("no display: no window")
	}
	if !strings.Contains(stderr.String(), "sudo amastan-agent enroll --server http://192.0.2.44:8010 --code-file FILE") {
		t.Errorf("terminal hint %q", stderr.String())
	}
}

func TestEnrolWindowInArabicKeepsAddressAndCodeLeftToRight(t *testing.T) {
	v := loadVectors(t)
	sys := newFakeSys()
	sys.script(zenityTool, func(context.Context, Cmd) (Result, error) { return Result{Exit: 1}, nil })
	h, _ := enrolHelper(t, sys, bundle(t, v), LangAR)
	h.Enrol(context.Background(), &bytes.Buffer{})
	c := sys.ran(zenityTool)[0]
	txt := argWith(c, "--text=")
	for _, want := range []string{"\u2066http://192.0.2.44:8010\u2069", "\u2066" + v.Anchors.CheckCode + "\u2069", "رمز التحقق", "رمز التسجيل"} {
		if !strings.Contains(txt, want) {
			t.Errorf("Arabic window lacks %q:\n%s", want, txt)
		}
	}
	if !contains(c.Env, "LANGUAGE=ar") || argWith(c, "--ok-label=") != "تسجيل" {
		t.Errorf("zenity env %v ok-label %q", c.Env, argWith(c, "--ok-label="))
	}
}
