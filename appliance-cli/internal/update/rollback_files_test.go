package update_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// buildBundleWithConfigs is buildBundle plus config_paths (rel under config/ -> body), re-signed.
func buildBundleWithConfigs(t *testing.T, root, version string, keys fixtureKeys, configs map[string]string) string {
	t.Helper()
	bundle := buildBundle(t, root, "lite", version, keys, false)
	raw, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man update.Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	for rel, body := range configs {
		member := filepath.Join("config", rel)
		writeFile(t, filepath.Join(bundle, member), body)
		man.ConfigPaths = append(man.ConfigPaths, rel)
		man.Members[filepath.ToSlash(member)] = shaFile(t, filepath.Join(bundle, member))
		// W9 item 7 round 2 (Q-MODE): the image mode of the file and of each directory above it.
		man.ConfigModes[filepath.ToSlash(rel)] = "0644"
		for d := filepath.Dir(rel); d != "."; d = filepath.Dir(d) {
			man.ConfigModes[filepath.ToSlash(d)+"/"] = "0755"
		}
	}
	var size int64
	for rel := range man.Members {
		fi, err := os.Stat(filepath.Join(bundle, rel))
		if err != nil {
			t.Fatal(err)
		}
		size += fi.Size()
	}
	man.SizeBytes = size
	out, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(bundle, "manifest.json"), string(out))
	signManifest(t, keys.key, filepath.Join(bundle, "manifest.json"), filepath.Join(bundle, "manifest.json.sig"))
	return bundle
}

// liveFiles: on N the Wasm filter and app.yaml exist; policy/ does not (the update makes it).
type liveFiles struct{ wasm, app, policyDir, extra string }

func seedLiveFiles(t *testing.T, root string) liveFiles {
	t.Helper()
	lf := liveFiles{
		wasm:      filepath.Join(root, "opt/amastan/config/my_wasm_filter.wasm"),
		app:       filepath.Join(root, "opt/amastan/app.yaml"),
		policyDir: filepath.Join(root, "opt/amastan/policy"),
		extra:     filepath.Join(root, "opt/amastan/policy/extra.yaml"),
	}
	writeFile(t, lf.wasm, "old-wasm")
	if err := os.Chmod(lf.wasm, 0o644); err != nil {
		t.Fatal(err)
	}
	writeFile(t, lf.app, "OLD=1\n")
	if err := os.Chmod(lf.app, 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		// As root (unshare --map-root-user) the owner is kept and restored too.
		if err := os.Lchown(lf.app, 1234, 1234); err != nil {
			t.Fatal(err)
		}
	}
	return lf
}

func configBundle(t *testing.T, root string) string {
	t.Helper()
	keys := genKeys(t, t.TempDir())
	return buildBundleWithConfigs(t, root, "1.2.0", keys, map[string]string{
		"app.yaml":          "NEW=1\n",
		"policy/extra.yaml": "EXTRA=1\n",
	})
}

func mustBeN(t *testing.T, root string, lf liveFiles) {
	t.Helper()
	if got := readText(t, lf.wasm); got != "old-wasm" {
		t.Fatalf("Wasm filter %q, want N's old-wasm", got)
	}
	if fi, _ := os.Lstat(lf.wasm); fi == nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("Wasm filter mode %v, want a 0644 file", fi)
	}
	if got := readText(t, lf.app); got != "OLD=1\n" {
		t.Fatalf("app.yaml %q, want N's", got)
	}
	fi, err := os.Lstat(lf.app)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("app.yaml mode %v %v, want 0600", fi, err)
	}
	if os.Geteuid() == 0 {
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 1234 {
			t.Fatalf("app.yaml owner %d:%d, want 1234:1234", st.Uid, st.Gid)
		}
	}
	for _, p := range []string{lf.extra, lf.policyDir} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s (made by the update) left after the rollback: %v", p, err)
		}
	}
	if got := readText(t, liveEnvPath(root)); got != envN {
		t.Fatalf("release.env %q, want N", got)
	}
}

func mustBeNext(t *testing.T, lf liveFiles) {
	t.Helper()
	if got := readText(t, lf.wasm); got != "wasm-bytes" {
		t.Fatalf("Wasm filter %q, want the update's", got)
	}
	if got := readText(t, lf.app); got != "NEW=1\n" {
		t.Fatalf("app.yaml %q, want the update's", got)
	}
	if got := readText(t, lf.extra); got != "EXTRA=1\n" {
		t.Fatalf("policy/extra.yaml %q, want the update's", got)
	}
}

// Problem 3: the automatic rollback used to restore release.env only, so N's images ran with the
// update's config and Wasm. Now the run's point keeps the files the update overwrites (bytes,
// mode, owner) and the ones it creates, and the rollback puts them back / removes them.
func TestAutomaticRollbackRestoresConfigAndWasm(t *testing.T) {
	root := testRoot(t)
	deps := timeoutDeps(onN(t, root))
	lf := seedLiveFiles(t, root)
	if _, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps}); err == nil {
		t.Fatal("expected the health timeout")
	}
	mustBeN(t, root, lf)
	mustKeepNMinus(t)
	mustHaveNoPoint(t)
}

// After a healthy update, previous/ keeps N's files; a manual rollback restores them.
func TestManualRollbackRestoresConfigAndWasm(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	lf := seedLiveFiles(t, root)
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	mustBeNext(t, lf)
	mustExist(t, filepath.Join(update.PreviousDir(), "point.json"))
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: baseDeps(t), Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	mustBeN(t, root, lf)
}

// A failure after the files were installed but before the restart (here: release.env cannot be
// rewritten) puts the files back from the run's point without restarting the stack.
func TestFailureBeforeRestartPutsTheFilesBack(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	lf := seedLiveFiles(t, root)
	restarts := 0
	deps.StackRestart = func() error { restarts++; return nil }
	deps.DockerLoad = func(string) error {
		// After the point is taken: release.env becomes a link, so the rewrite refuses it.
		live := liveEnvPath(root)
		copyPath := live + ".copy"
		writeFile(t, copyPath, envN)
		if err := os.Remove(live); err != nil {
			return err
		}
		return os.Symlink(copyPath, live)
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err == nil || task.State != "failed" {
		t.Fatalf("apply must fail at release.env: %v %+v", err, task)
	}
	if restarts != 0 {
		t.Fatalf("stack restarted %d times before the failure was undone", restarts)
	}
	if fi, err := os.Lstat(liveEnvPath(root)); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("release.env not put back as a file: %v %v", fi, err)
	}
	mustBeN(t, root, lf)
	mustKeepNMinus(t)
	mustHaveNoPoint(t)
}

// A target that is a symlink (or reached through one) is refused when the point is taken: the
// update does not start, nothing is written through the link, previous/ stays.
func TestRollbackPointRefusesLinkedTargets(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		root := testRoot(t)
		deps := onN(t, root)
		outside := filepath.Join(t.TempDir(), "victim.wasm")
		writeFile(t, outside, "outside")
		wasm := filepath.Join(root, "opt/amastan/config/my_wasm_filter.wasm")
		if err := os.Symlink(outside, wasm); err != nil {
			t.Fatal(err)
		}
		loads := 0
		deps.DockerLoad = func(string) error { loads++; return nil }
		keys := genKeys(t, t.TempDir())
		if _, err := update.Apply(update.ApplyOptions{BundleDir: buildBundle(t, root, "lite", "1.2.0", keys, false), StartedBy: "test", Deps: deps}); err == nil {
			t.Fatal("update started over a linked Wasm filter")
		}
		if loads != 0 {
			t.Fatalf("images loaded after the refusal: %d", loads)
		}
		if got := readText(t, outside); got != "outside" {
			t.Fatalf("link target written: %q", got)
		}
		if fi, err := os.Lstat(wasm); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("link replaced: %v %v", fi, err)
		}
		mustKeepNMinus(t)
		mustHaveNoPoint(t)
		if got := readText(t, liveEnvPath(root)); got != envN {
			t.Fatalf("release.env %q", got)
		}
	})
	t.Run("directory", func(t *testing.T) {
		root := testRoot(t)
		deps := onN(t, root)
		outside := t.TempDir()
		cfg := filepath.Join(root, "opt/amastan/config")
		if err := os.RemoveAll(cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, cfg); err != nil {
			t.Fatal(err)
		}
		keys := genKeys(t, t.TempDir())
		if _, err := update.Apply(update.ApplyOptions{BundleDir: buildBundle(t, root, "lite", "1.2.0", keys, false), StartedBy: "test", Deps: deps}); err == nil {
			t.Fatal("update started through a linked config directory")
		}
		if got := entries(t, outside); len(got) != 0 {
			t.Fatalf("written through the link: %v", got)
		}
		mustKeepNMinus(t)
		mustHaveNoPoint(t)
	})
}

// The point keeps the files root-only: files/ 0700, every copy and point.json 0600.
func TestRollbackPointKeepsFilesRootOnly(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	seedLiveFiles(t, root)
	checked := false
	deps.DockerLoad = func(string) error {
		checked = true
		files := filepath.Join(update.RollbackPointDir(), "files")
		if fi, err := os.Lstat(files); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("files/: %v %v", fi, err)
		}
		got := entries(t, files)
		if len(got) != 2 { // app.yaml and the Wasm filter existed; policy/extra.yaml did not
			t.Errorf("kept copies %v, want 2", got)
		}
		for _, n := range append(got, "../point.json") {
			if fi, err := os.Lstat(filepath.Join(files, n)); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v, want 0600", n, fi, err)
			}
		}
		return nil
	}
	if _, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps}); err != nil {
		t.Fatal(err)
	}
	if !checked {
		t.Fatal("docker load never ran")
	}
}

// A kept copy that does not match its recorded digest restores nothing (fail closed): the live
// files and release.env stay, and the task offers the rollback again.
func TestCorruptRollbackCopyRestoresNothing(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	lf := seedLiveFiles(t, root)
	if _, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps}); err != nil {
		t.Fatal(err)
	}
	files := filepath.Join(update.PreviousDir(), "files")
	for _, n := range entries(t, files) {
		writeFile(t, filepath.Join(files, n), "tampered")
	}
	task, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: baseDeps(t), Reason: "manual"})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("rollback from a corrupt slot: %v %+v", err, task)
	}
	mustBeNext(t, lf)
	if got := readText(t, liveEnvPath(root)); got != envNext {
		t.Fatalf("release.env %q changed by a refused restore", got)
	}
	if task.Error == nil || task.Error.Next == nil || task.Error.Next.Key != "update.rollbackOffer" {
		t.Fatalf("task next %+v", task.Error)
	}
}
