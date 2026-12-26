package update_test

// W9 item 7 round 2, Q-MODE (FINDING W9-UPDATE-FILE-MODE): the update gives each file the mode a
// fresh image gives that path (the signed manifest's config_modes), repairs a 0640 left by an
// earlier update, keeps an existing file's owner, makes a new file root:root, refuses a manifest
// that does not place a mode, and the rollback still restores the recorded original. The modes are
// set through the manifest JSON (config_modes), so these tests build before the field exists.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

var w97Configs = map[string]string{"app.yaml": "NEW=1\n", "policy/extra.yaml": "#!/bin/sh\nexit 0\n"}

// w97Modes: app.yaml as git's 100644 archived with umask 002, extra.yaml as 100755, their
// directories, and the Wasm filter where it is installed.
func w97Modes() map[string]string {
	return map[string]string{
		"app.yaml": "0664", "policy/": "0775", "policy/extra.yaml": "0775",
		"config/": "0775", "config/my_wasm_filter.wasm": "0644",
		// W9 Goblin pins: every fixture bundle ships config/goblin/IMAGE (buildBundle).
		"config/goblin/": "0755", "config/goblin/IMAGE": "0644",
	}
}

// w97Bundle is configBundle with config_modes set in the manifest, re-signed.
func w97Bundle(t *testing.T, root string, modes map[string]string) string {
	t.Helper()
	keys := genKeys(t, t.TempDir())
	bundle := buildBundleWithConfigs(t, root, "1.2.0", keys, w97Configs)
	path := filepath.Join(bundle, "manifest.json")
	var man map[string]any
	if err := json.Unmarshal([]byte(readText(t, path)), &man); err != nil {
		t.Fatal(err)
	}
	if modes != nil {
		man["config_modes"] = modes
	} else {
		delete(man, "config_modes")
	}
	out, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(out))
	signManifest(t, keys.key, path, filepath.Join(bundle, "manifest.json.sig"))
	return bundle
}

func w97Perm(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// seedLeftovers: app.yaml and the Wasm filter as an earlier update left them (0640).
func w97SeedLeftovers(t *testing.T, root string) liveFiles {
	t.Helper()
	lf := seedLiveFiles(t, root)
	for _, p := range []string{lf.app, lf.wasm} {
		if err := os.Chmod(p, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return lf
}

func TestW97AnUpdateGivesEachFileItsImageMode(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	lf := w97SeedLeftovers(t, root)
	task, err := update.Apply(update.ApplyOptions{BundleDir: w97Bundle(t, root, w97Modes()), StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	for p, want := range map[string]os.FileMode{
		lf.app:       0o664, // a 0640 left by an earlier update is repaired
		lf.extra:     0o775, // an executable keeps its exec bit
		lf.policyDir: 0o775, // a directory the update makes
		lf.wasm:      0o644,
	} {
		if got := w97Perm(t, p); got != want {
			t.Errorf("%s: mode %v, want %v", strings.TrimPrefix(p, root), got, want)
		}
	}
	if os.Geteuid() == 0 {
		if st := mustStat(t, lf.app); st.Uid != 1234 || st.Gid != 1234 {
			t.Errorf("app.yaml owner %d:%d, want the replaced file's 1234:1234", st.Uid, st.Gid)
		}
		if st := mustStat(t, lf.extra); st.Uid != 0 || st.Gid != 0 {
			t.Errorf("new policy/extra.yaml owner %d:%d, want root:root", st.Uid, st.Gid)
		}
	}
}

func mustStat(t *testing.T, p string) *syscall.Stat_t {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t)
}

func TestW97ARollbackRestoresTheRecordedModes(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	lf := w97SeedLeftovers(t, root)
	if task, err := update.Apply(update.ApplyOptions{BundleDir: w97Bundle(t, root, w97Modes()), StartedBy: "test", Deps: deps}); err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: baseDeps(t), Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{lf.app, lf.wasm} {
		if got := w97Perm(t, p); got != 0o640 {
			t.Errorf("%s after the rollback: %v, want the recorded 0640", strings.TrimPrefix(p, root), got)
		}
	}
	if _, err := os.Lstat(lf.policyDir); !os.IsNotExist(err) {
		t.Errorf("policy/ (made by the update) left after the rollback: %v", err)
	}
}

func TestW97AManifestThatDoesNotPlaceAModeIsRefused(t *testing.T) {
	for name, edit := range map[string]func(map[string]string){
		"no config_modes":     nil,
		"a file without":      func(m map[string]string) { delete(m, "app.yaml") },
		"a directory without": func(m map[string]string) { delete(m, "policy/") },
		"the Wasm without":    func(m map[string]string) { delete(m, "config/my_wasm_filter.wasm") },
		"world-writable":      func(m map[string]string) { m["app.yaml"] = "0666" },
		"not an octal mode":   func(m map[string]string) { m["app.yaml"] = "rw-r--r--" },
		"set-id bits":         func(m map[string]string) { m["policy/extra.yaml"] = "4755" },
	} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			deps := onN(t, root)
			var modes map[string]string
			if edit != nil {
				modes = w97Modes()
				edit(modes)
			}
			_, err := update.VerifyBundle(w97Bundle(t, root, modes), deps, "1.0.0")
			if err == nil || !strings.Contains(err.Error(), "config_modes") {
				t.Fatalf("a manifest that does not place every mode must be refused at verify: %v", err)
			}
		})
	}
}
