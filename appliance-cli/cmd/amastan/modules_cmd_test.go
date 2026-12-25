package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recRunner struct {
	get              map[string]string
	sets             []string
	restarts, sawGet int
}

func (r *recRunner) RuntimeGet(k string) (string, error) { r.sawGet++; return r.get[k], nil }
func (r *recRunner) RuntimeSet(kv string) error          { r.sets = append(r.sets, kv); return nil }
func (r *recRunner) StackRestart() error                 { r.restarts++; return nil }

func modulesRepoRoot(t *testing.T) string {
	t.Helper()
	wd, _ := os.Getwd()
	for d := wd; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "scripts", "release", "lib-community-compose.sh")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			t.Fatal("repo root not found")
		}
	}
}

func withRunner(t *testing.T, r *recRunner, tty bool, stdin string) {
	t.Helper()
	oldR, oldT, oldS := modulesRunner, stdinIsTTY, modulesStdin
	modulesRunner, stdinIsTTY, modulesStdin = r, func() bool { return tty }, strings.NewReader(stdin)
	t.Cleanup(func() { modulesRunner, stdinIsTTY, modulesStdin = oldR, oldT, oldS })
}

func community() *recRunner {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	return &recRunner{get: map[string]string{"SWG_COMPOSE_CMD": "docker compose compose/packs/community-pack.yml", "ADMIN_UI_SCHEME": "http"}}
}

func TestModulesWithoutYesOnNonTTYChangesNothing(t *testing.T) {
	r := community()
	withRunner(t, r, false, "y\n")
	var out, errb bytes.Buffer
	code := runModules(modulesRepoRoot(t), "on", "ai_guard", false, &out, &errb)
	if code != 1 || len(r.sets) != 0 || r.restarts != 0 {
		t.Fatalf("code=%d sets=%v restarts=%d", code, r.sets, r.restarts)
	}
	if !strings.Contains(out.String(), "This restarts the stack and pauses browsing for about a minute. Continue? [y/N]") {
		t.Fatal(out.String())
	}
}

func TestModulesPromptAnswers(t *testing.T) {
	for answer, want := range map[string]int{"y\n": 0, "n\n": 1, "\n": 1} {
		r := community()
		withRunner(t, r, true, answer)
		code := runModules(modulesRepoRoot(t), "on", "ai_guard", false, &bytes.Buffer{}, &bytes.Buffer{})
		if code != want || (want == 0) != (r.restarts == 1) {
			t.Fatalf("answer %q: code=%d restarts=%d", answer, code, r.restarts)
		}
	}
}

func TestModulesYesSkipsPromptAndRefusalsExitTwo(t *testing.T) {
	r := community()
	withRunner(t, r, false, "")
	var out, errb bytes.Buffer
	if code := runModules(modulesRepoRoot(t), "on", "ai_guard", true, &out, &errb); code != 0 || r.restarts != 1 {
		t.Fatalf("code=%d %s", code, errb.String())
	}
	if strings.Contains(out.String(), "Continue?") {
		t.Fatal("--yes must not prompt")
	}
	errb.Reset()
	if code := runModules(modulesRepoRoot(t), "on", "dlp", false, &out, &errb); code != 2 ||
		strings.TrimSpace(errb.String()) != "Only ai_guard can be switched here; use Setup for other modules." {
		t.Fatalf("code=%d %q", code, errb.String())
	}
	lite := &recRunner{get: map[string]string{"SWG_COMPOSE_CMD": "docker compose compose/packs/lite-pack.yml", "ADMIN_UI_SCHEME": "http"}}
	withRunner(t, lite, true, "y\n")
	errb.Reset()
	if code := runModules(modulesRepoRoot(t), "off", "ai_guard", false, &out, &errb); code != 2 ||
		strings.TrimSpace(errb.String()) != "ai_guard is not included in Amastan Lite." || len(lite.sets) != 0 {
		t.Fatalf("code=%d %q", code, errb.String())
	}
}

func TestModulesBadArgumentsPrintUsageNotUnknownCommand(t *testing.T) {
	for _, args := range [][]string{{"modules"}, {"modules", "on"}, {"modules", "on", "ai_guard", "extra"}, {"modules", "show", "x"}, {"modules", "bogus"}} {
		var out, errb bytes.Buffer
		code := execute(args, &out, &errb)
		if code != 2 || strings.Contains(errb.String(), "unknown command \"modules\"") || !strings.Contains(errb.String(), "amastan modules on|off ai_guard [--yes]") {
			t.Fatalf("%v: code=%d stderr=%q", args, code, errb.String())
		}
	}
}

func TestModulesAlreadyInStateDoesNotPromptOrRestart(t *testing.T) {
	r := community()
	r.get["AMASTAN_COMMUNITY_MODULES"] = "core,ai_guard"
	r.get["SWG_COMPOSE_CMD"] += " -f compose/community/appliance-ai-guard.yml"
	r.get["SWG_MODULES_ENABLED"] = "core,ai_guard"
	withRunner(t, r, true, "y\n")
	var out bytes.Buffer
	if code := runModules(modulesRepoRoot(t), "on", "ai_guard", false, &out, &bytes.Buffer{}); code != 0 ||
		out.String() != "ai_guard is already on.\n" || r.restarts != 0 || len(r.sets) != 0 {
		t.Fatalf("%q %v %d", out.String(), r.sets, r.restarts)
	}
}

// Row 44: after a partial `on` (the list write failed), `off` is not "already off": it asks, then
// rewrites all three keys and restarts.
func TestModulesOffAfterAPartialOnRewritesAllThreeKeys(t *testing.T) {
	r := community()
	r.get["SWG_COMPOSE_CMD"] += " -f compose/community/appliance-ai-guard.yml"
	r.get["SWG_MODULES_ENABLED"] = "core,ai_guard"
	withRunner(t, r, true, "y\n")
	var out bytes.Buffer
	if code := runModules(modulesRepoRoot(t), "off", "ai_guard", false, &out, &bytes.Buffer{}); code != 0 ||
		strings.Contains(out.String(), "already") || len(r.sets) != 3 || r.restarts != 1 {
		t.Fatalf("%q %v %d", out.String(), r.sets, r.restarts)
	}
}
