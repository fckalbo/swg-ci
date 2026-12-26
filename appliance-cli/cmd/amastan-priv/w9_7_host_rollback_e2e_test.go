package main

// W9 item 7 rebase round, F (RULINGS (CTO) W9 ITEM 7 GROK ROUND, P4): one end-to-end test. A real
// update.Apply of a signed bundle, with deps.StackRestart = liveUpdateStackRestart (the real
// refresh): the refresh records host.json in the rollback point (the test never writes it) and
// installs; a later step (the stack restart) fails; the rollback restores each host file (its
// bytes, mode and owner, and a file the update added removed), and its restart installs nothing.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func w97fWrite(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func w97fSHA(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// w97fBundle: a signed community bundle 1.2.0 (one image, the Wasm filter, an SBOM), as
// internal/update's fixture builds it; the on-box pinned key is the fixture's.
func w97fBundle(t *testing.T, root string) string {
	t.Helper()
	if _, err := exec.LookPath("cosign"); err != nil {
		t.Fatalf("cosign not on PATH: the end-to-end update needs a signed bundle")
	}
	keyDir := t.TempDir()
	prefix := filepath.Join(keyDir, "stub")
	gen := exec.Command("cosign", "generate-key-pair", "--output-key-prefix", prefix)
	gen.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("generate-key-pair: %v: %s", err, out)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	w97fWrite(t, filepath.Join(dir, "images/sidecar.tar.zst"), "fake-image-bytes-1.2.0", 0o644)
	w97fWrite(t, filepath.Join(dir, "wasm/my_wasm_filter.wasm"), "wasm-bytes-1.2.0", 0o644)
	imgDigest := "sha256:" + w97fSHA(t, filepath.Join(dir, "images/sidecar.tar.zst"))
	sbom, _ := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"components": []any{map[string]any{
			"type": "container", "name": "amastan/sidecar", "version": imgDigest,
			"hashes": []any{map[string]any{"alg": "SHA-256", "content": strings.TrimPrefix(imgDigest, "sha256:")}},
		}},
	})
	w97fWrite(t, filepath.Join(dir, "sbom/cyclonedx.json"), string(sbom), 0o644)
	w97fWrite(t, filepath.Join(dir, "RELEASE.pub"), "NOT-THE-PINNED-KEY\n", 0o644)
	w97fWrite(t, filepath.Join(dir, "migrations/manifest.json"), "[]\n", 0o644)
	// W9 Goblin pins: every bundle ships config/goblin/IMAGE (a bundle without it is refused).
	w97fWrite(t, filepath.Join(dir, "config/config/goblin/IMAGE"), "GOBLIN_VENDORED_COMMIT=1111111111111111111111111111111111111111\n"+
		"GOBLIN_CONTROL_IMAGE=goblin-control:1111111\nGOBLIN_RUNNER_IMAGE=goblin-runner:1111111\n", 0o644)
	members := map[string]string{}
	var size int64
	for _, rel := range []string{"images/sidecar.tar.zst", "wasm/my_wasm_filter.wasm", "sbom/cyclonedx.json", "RELEASE.pub", "migrations/manifest.json", "config/config/goblin/IMAGE"} {
		members[rel] = w97fSHA(t, filepath.Join(dir, rel))
		st, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		size += st.Size()
	}
	format := update.ManifestFormat
	man := update.Manifest{
		Format: &format, ReleaseVersion: "1.2.0", GitRef: "w97f", Edition: "community", Layout: "standard",
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		Images:      []update.ImageEntry{{Name: "amastan/sidecar", Digest: imgDigest, Bundle: "images/sidecar.tar.zst"}},
		Wasm:        &update.WasmEntry{SHA256: members["wasm/my_wasm_filter.wasm"], Path: "wasm/my_wasm_filter.wasm"},
		ConfigPaths: []string{"config/goblin/IMAGE"},
		ConfigModes: map[string]string{"config/": "0755", "config/my_wasm_filter.wasm": "0644", "config/goblin/": "0755", "config/goblin/IMAGE": "0644"},
		SBOM:        []string{"sbom/cyclonedx.json"},
		Migrations:  []update.MigrationStep{{Name: "ensure_indexes", Reversible: true}},
		SizeBytes:   size, Members: members,
		AgentPackage: &update.AgentPackageRef{Present: true, Path: "agent/"},
	}
	raw, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	w97fWrite(t, filepath.Join(dir, "manifest.json"), string(raw), 0o644)
	pub, err := os.ReadFile(prefix + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	w97fWrite(t, filepath.Join(root, "etc/amastan/release/cosign.pub"), string(pub), 0o644)
	sign := exec.Command(filepath.Join("..", "..", "..", "scripts/release/sign-release-blob.sh"),
		"--key", prefix+".key", "--artifact", filepath.Join(dir, "manifest.json"), "--signature", filepath.Join(dir, "manifest.json.sig"))
	sign.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
	if out, err := sign.CombinedOutput(); err != nil {
		t.Fatalf("sign: %v: %s", err, out)
	}
	return dir
}

// w97fDeps: the probes pass; the restart is the real one (the refresh, then the stack restart).
func w97fDeps(t *testing.T) update.Deps {
	t.Helper()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	dockerRoot := t.TempDir()
	return update.Deps{
		FreeBytes: func(string) (uint64, error) { return 100 << 30, nil },
		FilesystemID: func(p string) (uint64, error) {
			if p == dockerRoot {
				return 2, nil
			}
			return 1, nil
		},
		DockerRoot: func() (string, error) { return dockerRoot, nil },
		CosignVerify: func(key, artifact, sig string) error {
			out, err := exec.Command("cosign", "verify-blob", "--key", key, "--signature", sig, "--insecure-ignore-tlog=true", artifact).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		},
		EdgeReady:        func() (bool, error) { return true, nil },
		LatestBackupAt:   func() (time.Time, bool, error) { return now.Add(-5 * time.Minute), true, nil },
		CAOK:             func() (bool, string) { return true, "" },
		LicenceOK:        func() (bool, string) { return true, "" },
		HAPeerOK:         func() (bool, string) { return true, "n/a" },
		InstalledEdition: func() (string, error) { return "community", nil },
		InstalledVersion: func() (string, error) { return "1.1.0", nil },
		DockerLoad:       func(string) error { return nil },
		StackRestart:     liveUpdateStackRestart,
		UnitsChanged:     refreshUnitsChanged,
		Now:              func() time.Time { return now },
		After: func(time.Duration) <-chan time.Time {
			ch := make(chan time.Time, 1)
			ch <- now
			return ch
		},
	}
}

type w97fPrior struct {
	body     string
	mode     os.FileMode
	uid, gid uint32
}

// w97fHostFiles: every regular file under the host trees the refresh installs into.
func w97fHostFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, tree := range []string{"etc/systemd/system", "etc/ssh/sshd_config.d", "etc/sysctl.d", "usr/local/sbin", "usr/lib/amastan"} {
		_ = filepath.Walk(filepath.Join(root, tree), func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				out = append(out, "/"+strings.TrimPrefix(p, root+"/"))
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

// w97fUpdateRoot: the update layout of a community box on 1.1.0 with 1.0.0 in previous/, under the
// refresh test root.
func w97fUpdateRoot(t *testing.T, root string) {
	t.Helper()
	for k, v := range map[string]string{
		"AMASTAN_UPDATE_ROOT":      filepath.Join(root, "var/lib/amastan/update"),
		"AMASTAN_TASKS_DIR":        filepath.Join(root, "var/lib/amastan/tasks"),
		"AMASTAN_EDITION_FILE":     filepath.Join(root, "etc/amastan/edition"),
		"AMASTAN_COSIGN_PUB_FORCE": filepath.Join(root, "etc/amastan/release/cosign.pub"),
	} {
		t.Setenv(k, v)
	}
	w97fWrite(t, filepath.Join(root, "etc/amastan/edition"), "community\n", 0o644)
	w97fWrite(t, filepath.Join(root, "etc/amastan/release.env"), "AMASTAN_PRODUCT_IMAGE_TAG=r1.1.0-n\nAMASTAN_RELEASE_VERSION=1.1.0\n", 0o644)
	w97fWrite(t, filepath.Join(root, "opt/amastan/config/my_wasm_filter.wasm"), "old-wasm", 0o644)
	w97fWrite(t, filepath.Join(root, "etc/ssh/sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\n", 0o644)
	if err := update.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	w97fWrite(t, filepath.Join(update.PreviousDir(), "release.env"), "AMASTAN_PRODUCT_IMAGE_TAG=r1.0.0-old\nAMASTAN_RELEASE_VERSION=1.0.0\n", 0o644)
}

func TestW97FTheRealRefreshRecordsAndAFailedUpdateRestoresEachHostFile(t *testing.T) {
	root, calls, _ := w97HardenRoot(t)
	w97fUpdateRoot(t, root)

	// The host files before the update: three that exist (their own bytes, modes and, as root, an
	// owner of their own); every other file the refresh installs is added by the update.
	prior := map[string]w97fPrior{
		"/etc/systemd/system/amastan-stack.service":        {body: "old stack unit\n", mode: 0o600},
		"/etc/ssh/sshd_config.d/40-amastan-hardening.conf": {body: "old hardening\n", mode: 0o640},
		"/usr/local/sbin/amastan-stack-up":                 {body: "#!/bin/sh\n# old stack-up\n", mode: 0o700},
	}
	for host, p := range prior {
		live := filepath.Join(root, strings.TrimPrefix(host, "/"))
		w97fWrite(t, live, p.body, p.mode)
		if os.Geteuid() == 0 {
			if err := os.Lchown(live, 1234, 2345); err != nil {
				t.Fatal(err)
			}
		}
		st, err := os.Lstat(live)
		if err != nil {
			t.Fatal(err)
		}
		sys := st.Sys().(*syscall.Stat_t)
		p.uid, p.gid = sys.Uid, sys.Gid
		prior[host] = p
	}
	var before []string
	for host := range prior {
		before = append(before, host)
	}
	sort.Strings(before)
	if got := w97fHostFiles(t, root); !reflect.DeepEqual(got, before) {
		t.Fatalf("host files before the update %v, want %v", got, before)
	}

	// The later step that fails: the stack restart after the refresh. The record must be the
	// refresh's own, on disk when the refresh is done.
	var recorded map[string]bool
	restarts := 0
	testStackRestarter = func() error {
		restarts++
		*calls = append(*calls, "stack restart")
		if restarts > 1 {
			return nil // the rollback's
		}
		raw, err := os.ReadFile(filepath.Join(update.RollbackPointDir(), "host-files", "host.json"))
		if err != nil {
			t.Errorf("the refresh did not record host.json in the rollback point: %v", err)
			return errors.New("W97F no record")
		}
		var rec struct {
			Files []struct {
				Path    string `json:"path"`
				Existed bool   `json:"existed"`
			} `json:"files"`
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Errorf("host.json: %v", err)
		}
		recorded = map[string]bool{}
		for _, f := range rec.Files {
			recorded[f.Path] = f.Existed
		}
		if got := w97ReadLog(t, filepath.Join(root, "etc/systemd/system/amastan-stack.service")); got == prior["/etc/systemd/system/amastan-stack.service"].body {
			t.Errorf("the refresh did not install the new stack unit before the failing step")
		}
		return errors.New("W97F the stack did not come up")
	}

	task, err := update.Apply(update.ApplyOptions{BundleDir: w97fBundle(t, root), StartedBy: "test", Deps: w97fDeps(t)})
	if err == nil || task == nil || task.State == "done" {
		t.Fatalf("a failed stack restart must fail the update: %v %+v", err, task)
	}
	if restarts != 2 {
		t.Fatalf("stack restarts %d, want 2 (the update's, then the rollback's)", restarts)
	}
	for host := range prior {
		if existed, ok := recorded[host]; !ok || !existed {
			t.Errorf("host.json names %s existed=%v (present %v), want it recorded as existing", host, existed, ok)
		}
	}
	if existed, ok := recorded["/etc/sysctl.d/99-amastan-hardening.conf"]; !ok || existed {
		t.Errorf("host.json names the sysctl file existed=%v (present %v), want it recorded as absent", existed, ok)
	}

	for host, p := range prior {
		live := filepath.Join(root, strings.TrimPrefix(host, "/"))
		st, err := os.Lstat(live)
		if err != nil {
			t.Errorf("%s: %v, want it back", host, err)
			continue
		}
		sys := st.Sys().(*syscall.Stat_t)
		if got := w97ReadLog(t, live); got != p.body || st.Mode().Perm() != p.mode || !st.Mode().IsRegular() || sys.Uid != p.uid || sys.Gid != p.gid {
			t.Errorf("%s = %q %v %d:%d, want its prior %q %v %d:%d back", host, got, st.Mode(), sys.Uid, sys.Gid, p.body, p.mode, p.uid, p.gid)
		}
	}
	if got := w97fHostFiles(t, root); !reflect.DeepEqual(got, before) {
		t.Errorf("host files after the rollback %v, want only %v (every file the update added removed)", got, before)
	}
	want := []string{
		"systemctl daemon-reload", "systemctl try-restart amastan-host-firewall.service", "stack restart",
		"systemctl daemon-reload", "systemctl try-restart amastan-host-firewall.service", "stack restart",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Errorf("calls %v, want %v (the refresh's, then the rollback restart's, which installs nothing)", *calls, want)
	}
	if got := w97ReadLog(t, filepath.Join(root, "opt/amastan/config/my_wasm_filter.wasm")); got != "old-wasm" {
		t.Errorf("the Wasm filter %q, want N's back", got)
	}
}
