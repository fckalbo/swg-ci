package modules

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRunner struct {
	get     map[string]string
	sets    []string
	restart int
	failSet bool
	failNth int // 1-based RuntimeSet call that fails (0 = none)
	calls   int
}

func (f *fakeRunner) RuntimeGet(k string) (string, error) { return f.get[k], nil }
func (f *fakeRunner) RuntimeSet(kv string) error {
	f.calls++
	if f.failSet || f.failNth == f.calls {
		return errors.New("boom")
	}
	f.sets = append(f.sets, kv)
	return nil
}
func (f *fakeRunner) StackRestart() error { f.restart++; return nil }

func (f *fakeRunner) set(key string) string {
	for _, kv := range f.sets {
		if strings.HasPrefix(kv, key+"=") {
			return strings.TrimPrefix(kv, key+"=")
		}
	}
	return ""
}

func repoRoot(t *testing.T) string {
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

const communityCmd = "docker compose -p amastan-community -f docker-compose.yml compose/packs/community-pack.yml"

func community(mods string) *fakeRunner {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	return &fakeRunner{get: map[string]string{"SWG_COMPOSE_CMD": communityCmd, "AMASTAN_COMMUNITY_MODULES": mods, "ADMIN_UI_SCHEME": "http"}}
}

const overlay = "compose/community/appliance-ai-guard.yml"

func TestSwitchOnFromPackDefaults(t *testing.T) {
	r := community("")
	var out bytes.Buffer
	if err := Switch(repoRoot(t), r, "ai_guard", true, &out); err != nil {
		t.Fatal(err)
	}
	mods := r.set("AMASTAN_COMMUNITY_MODULES")
	for _, want := range []string{"core", "dlp", "rbi", "ai-edge", "ai_guard"} {
		if !has(strings.Split(mods, ","), want) {
			t.Fatalf("module list %q lacks %s", mods, want)
		}
	}
	if !has(strings.Split(r.set("SWG_MODULES_ENABLED"), ","), "ai_guard") {
		t.Fatal(r.sets)
	}
	if !strings.Contains(r.set("SWG_COMPOSE_CMD"), overlay) {
		t.Fatal("overlay missing from " + r.set("SWG_COMPOSE_CMD"))
	}
	if len(r.sets) != 3 || r.restart != 1 {
		t.Fatalf("sets=%v restart=%d", r.sets, r.restart)
	}
	if out.String() != "ai_guard is on. The stack is restarting; browsing pauses for about a minute.\n" {
		t.Fatalf("%q", out.String())
	}
}

func TestSwitchOffRemovesOnlyTheGuard(t *testing.T) {
	r := community("core,dlp,ai_guard")
	var out bytes.Buffer
	if err := Switch(repoRoot(t), r, "ai_guard", false, &out); err != nil {
		t.Fatal(err)
	}
	if got := r.set("AMASTAN_COMMUNITY_MODULES"); got != "core,dlp" {
		t.Fatalf("got %q", got)
	}
	if got := r.set("SWG_MODULES_ENABLED"); got != "core,dlp" {
		t.Fatalf("enabled %q", got)
	}
	if strings.Contains(r.set("SWG_COMPOSE_CMD"), overlay) {
		t.Fatal("overlay still present")
	}
	if !strings.Contains(out.String(), "ai_guard is off. The stack is restarting") {
		t.Fatal(out.String())
	}
}

func TestSwitchRefusesLiteAndOtherModules(t *testing.T) {
	root := repoRoot(t)
	lite := &fakeRunner{get: map[string]string{"SWG_COMPOSE_CMD": strings.Replace(communityCmd, "community-pack", "lite-pack", 1), "ADMIN_UI_SCHEME": "http"}}
	err := Switch(root, lite, "ai_guard", true, &bytes.Buffer{})
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 || ee.Msg != "ai_guard is not included in Amastan Lite." {
		t.Fatalf("lite: %v", err)
	}
	other := community("")
	err = Switch(root, other, "dlp", true, &bytes.Buffer{})
	if !errors.As(err, &ee) || ee.Code != 2 || ee.Msg != "Only ai_guard can be switched here; use Setup for other modules." {
		t.Fatalf("other: %v", err)
	}
	if len(lite.sets)+len(other.sets) != 0 || lite.restart+other.restart != 0 {
		t.Fatal("a refusal changed something")
	}
}

func TestShowPrintsPackModulesAndGuard(t *testing.T) {
	var out bytes.Buffer
	if err := Show(repoRoot(t), community("core,dlp,ai_guard"), &out); err != nil {
		t.Fatal(err)
	}
	want := "Pack: community\nModules: core,ai_guard,dlp\nai_guard: on\n"
	if out.String() != want {
		t.Fatalf("%q", out.String())
	}
	out.Reset()
	if err := Show(repoRoot(t), community(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ai_guard: off") {
		t.Fatal(out.String())
	}
}

func TestSetFailureStopsBeforeRestart(t *testing.T) {
	r := community("core")
	r.failSet = true
	if err := Switch(repoRoot(t), r, "ai_guard", true, &bytes.Buffer{}); err == nil || r.restart != 0 {
		t.Fatalf("err=%v restart=%d", err, r.restart)
	}
}

func TestSwitchWritesTheListLastAndReportsAPartialSave(t *testing.T) {
	for _, nth := range []int{2, 3} {
		r := community("core")
		r.failNth = nth
		err := Switch(repoRoot(t), r, "ai_guard", true, &bytes.Buffer{})
		var ee *ExitError
		if !errors.As(err, &ee) || ee.Code != 1 ||
			ee.Msg != "ai_guard was partly saved and is not active yet. Run the same command again." {
			t.Fatalf("write %d failing: %v", nth, err)
		}
		if r.restart != 0 {
			t.Fatalf("write %d failing: the stack was restarted", nth)
		}
		for _, kv := range r.sets {
			if strings.HasPrefix(kv, "AMASTAN_COMMUNITY_MODULES=") && nth == 3 {
				t.Fatal("the list was written although its write failed")
			}
		}
	}
	r := community("core")
	if err := Switch(repoRoot(t), r, "ai_guard", true, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if len(r.sets) != 3 || !strings.HasPrefix(r.sets[0], "SWG_COMPOSE_CMD=") ||
		!strings.HasPrefix(r.sets[1], "SWG_MODULES_ENABLED=") || !strings.HasPrefix(r.sets[2], "AMASTAN_COMMUNITY_MODULES=") {
		t.Fatalf("write order: %v", r.sets)
	}
}

func TestSwitchFirstWriteFailureIsNotApplied(t *testing.T) {
	r := community("core")
	r.failNth = 1
	err := Switch(repoRoot(t), r, "ai_guard", true, &bytes.Buffer{})
	var ee *ExitError
	if err == nil || errors.As(err, &ee) || !strings.HasPrefix(err.Error(), "not applied:") {
		t.Fatalf("%v", err)
	}
}

func TestShowOnLiteResolvesTheLiteList(t *testing.T) {
	lite := &fakeRunner{get: map[string]string{"SWG_COMPOSE_CMD": strings.Replace(communityCmd, "community-pack", "lite-pack", 1), "ADMIN_UI_SCHEME": "http"}}
	var out bytes.Buffer
	if err := Show(repoRoot(t), lite, &out); err != nil {
		t.Fatal(err)
	}
	want := "Pack: lite\nModules: core,rbi\nai_guard: not included in Amastan Lite\n"
	if out.String() != want {
		t.Fatalf("%q want %q", out.String(), want)
	}
}

func TestSwitchToTheCurrentStateDoesNothing(t *testing.T) {
	for _, c := range []struct {
		mods, want string
		on         bool
	}{{"core,ai_guard", "ai_guard is already on.\n", true}, {"core,dlp", "ai_guard is already off.\n", false}} {
		r := community(c.mods)
		if c.on { // all three keys agree: the overlay in the compose command, ai_guard in the enabled list
			r.get["SWG_COMPOSE_CMD"] = communityCmd + " -f " + overlay
			r.get["SWG_MODULES_ENABLED"] = "core,ai_guard"
		}
		var out bytes.Buffer
		if err := Switch(repoRoot(t), r, "ai_guard", c.on, &out); err != nil {
			t.Fatal(err)
		}
		if out.String() != c.want || len(r.sets) != 0 || r.restart != 0 {
			t.Fatalf("%q sets=%v restart=%d", out.String(), r.sets, r.restart)
		}
	}
}

// Row 44: after a partial `on` (compose command and enabled list written, the list not), `off` is
// not "already off": it rewrites all three keys and restarts; and a list that says on with a
// compose command lacking the overlay is not "already on".
func TestASwitchRewritesAllThreeKeysWhenTheyDisagree(t *testing.T) {
	r := community("core")
	r.get["SWG_COMPOSE_CMD"] = communityCmd + " -f " + overlay
	r.get["SWG_MODULES_ENABLED"] = "core,ai_guard"
	var out bytes.Buffer
	if err := Switch(repoRoot(t), r, "ai_guard", false, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "already") || len(r.sets) != 3 || r.restart != 1 {
		t.Fatalf("%q sets=%v restart=%d", out.String(), r.sets, r.restart)
	}
	if strings.Contains(r.set("SWG_COMPOSE_CMD"), overlay) || has(splitList(r.set("SWG_MODULES_ENABLED")), "ai_guard") ||
		has(splitList(r.set("AMASTAN_COMMUNITY_MODULES")), "ai_guard") {
		t.Fatalf("off left the guard somewhere: %v", r.sets)
	}
	r = community("core,ai_guard") // the list says on, the compose command does not run the guard
	out.Reset()
	if err := Switch(repoRoot(t), r, "ai_guard", true, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "already") || len(r.sets) != 3 || r.restart != 1 ||
		!strings.Contains(r.set("SWG_COMPOSE_CMD"), overlay) {
		t.Fatalf("%q sets=%v restart=%d", out.String(), r.sets, r.restart)
	}
}

func TestCheckRefusesOtherPacks(t *testing.T) {
	r := &fakeRunner{get: map[string]string{"SWG_COMPOSE_CMD": strings.Replace(communityCmd, "community-pack", "business-pack", 1), "ADMIN_UI_SCHEME": "http"}}
	err := Switch(repoRoot(t), r, "ai_guard", true, &bytes.Buffer{})
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 || ee.Msg != "Only the Community pack can switch ai_guard." || len(r.sets) != 0 {
		t.Fatalf("%v", err)
	}
}
