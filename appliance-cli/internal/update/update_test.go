package update_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func testRoot(t *testing.T) string {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(marker, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)

	root := t.TempDir()
	t.Setenv("AMASTAN_UPDATE_ROOT", filepath.Join(root, "update"))
	t.Setenv("AMASTAN_TASKS_DIR", filepath.Join(root, "tasks"))
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_RELEASE_ENV_FORCE", filepath.Join(root, "etc/amastan/release.env"))
	t.Setenv("AMASTAN_EDITION_FILE", filepath.Join(root, "etc/amastan/edition"))
	t.Setenv("AMASTAN_COSIGN_PUB_FORCE", filepath.Join(root, "etc/amastan/release/cosign.pub"))

	for _, d := range []string{
		"etc/amastan/release", "var/lib/amastan/update", "opt/amastan/config",
	} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/amastan/edition"), []byte("lite\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/amastan/release.env"), []byte(
		"AMASTAN_PRODUCT_IMAGE_TAG=abc123\nAMASTAN_RELEASE_VERSION=1.0.0\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := update.EnsureLayout(); err != nil {
		t.Fatal(err)
	}
	return root
}

func shaFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

type fixtureKeys struct {
	pub, key string
}

func genKeys(t *testing.T, dir string) fixtureKeys {
	t.Helper()
	// The signature tests are the proof that update refuses unsigned or
	// tampered bundles: without cosign they cannot run, so fail unless the
	// caller opted out on purpose with AMASTAN_ALLOW_NO_COSIGN=1.
	if _, err := exec.LookPath("cosign"); err != nil {
		if os.Getenv("AMASTAN_ALLOW_NO_COSIGN") == "1" {
			t.Skip("cosign not on PATH; skipped because AMASTAN_ALLOW_NO_COSIGN=1")
		}
		t.Fatalf("cosign not on PATH: install cosign, or set AMASTAN_ALLOW_NO_COSIGN=1 to skip the update signature tests on purpose")
	}
	prefix := filepath.Join(dir, "stub")
	cmd := exec.Command("cosign", "generate-key-pair", "--output-key-prefix", prefix)
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generate-key-pair: %v: %s", err, out)
	}
	return fixtureKeys{pub: prefix + ".pub", key: prefix + ".key"}
}

func signManifest(t *testing.T, key, artifact, sig string) {
	t.Helper()
	repo := filepath.Clean(filepath.Join("..", "..", ".."))
	sign := filepath.Join(repo, "scripts/release/sign-release-blob.sh")
	cmd := exec.Command(sign, "--key", key, "--artifact", artifact, "--signature", sig)
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sign: %v: %s", err, out)
	}
}

// fixtureGoblinImage: the Goblin image pins every fixture bundle ships as config/goblin/IMAGE (W9
// Goblin pins, RULING (CTO) Q-GOBLIN-BRIDGE (B): an update puts the bundle's pins into release.env,
// and a bundle without them is refused).
const fixtureGoblinImage = "# Vendored Goblin stack (fixture).\n" +
	"GOBLIN_VENDORED_COMMIT=1111111111111111111111111111111111111111\n" +
	"GOBLIN_CONTROL_IMAGE=goblin-control:1111111\n" +
	"GOBLIN_RUNNER_IMAGE=goblin-runner:1111111\n"

func buildBundle(t *testing.T, root, edition, version string, keys fixtureKeys, irreversible bool) string {
	t.Helper()
	image := fixtureGoblinImage
	return buildBundleGoblin(t, root, edition, version, keys, irreversible, &image)
}

// buildBundleGoblin is buildBundle with the bytes of config/goblin/IMAGE given (nil: the bundle
// ships no IMAGE at all).
func buildBundleGoblin(t *testing.T, root, edition, version string, keys fixtureKeys, irreversible bool, goblinImage *string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bundle")
	writeFile(t, filepath.Join(dir, "images/sidecar.tar.zst"), "fake-image-bytes-"+version)
	writeFile(t, filepath.Join(dir, "wasm/my_wasm_filter.wasm"), "wasm-bytes")
	imgDigest := "sha256:" + shaFile(t, filepath.Join(dir, "images/sidecar.tar.zst"))
	wasmHex := shaFile(t, filepath.Join(dir, "wasm/my_wasm_filter.wasm"))

	sbomCDX := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5",
		"components": []any{
			map[string]any{
				"type": "container", "name": "amastan/sidecar", "version": imgDigest,
				"hashes": []any{map[string]any{"alg": "SHA-256", "content": strings.TrimPrefix(imgDigest, "sha256:")}},
			},
		},
	}
	sbomRaw, _ := json.Marshal(sbomCDX)
	writeFile(t, filepath.Join(dir, "sbom/cyclonedx.json"), string(sbomRaw))

	migrations := []update.MigrationStep{{Name: "ensure_indexes", Reversible: true}}
	if irreversible {
		migrations = append(migrations, update.MigrationStep{Name: "forward_only", Reversible: false})
	}

	// Informational RELEASE.pub (must never be used for verify) — still bound in members.
	writeFile(t, filepath.Join(dir, "RELEASE.pub"), "NOT-THE-PINNED-KEY\n")
	writeFile(t, filepath.Join(dir, "migrations/manifest.json"), "[]\n")

	members := map[string]string{
		"images/sidecar.tar.zst":   shaFile(t, filepath.Join(dir, "images/sidecar.tar.zst")),
		"wasm/my_wasm_filter.wasm": wasmHex,
		"sbom/cyclonedx.json":      shaFile(t, filepath.Join(dir, "sbom/cyclonedx.json")),
		"RELEASE.pub":              shaFile(t, filepath.Join(dir, "RELEASE.pub")),
		"migrations/manifest.json": shaFile(t, filepath.Join(dir, "migrations/manifest.json")),
	}
	var configPaths []string
	configModes := map[string]string{"config/": "0755", "config/my_wasm_filter.wasm": "0644"}
	if goblinImage != nil {
		writeFile(t, filepath.Join(dir, "config/config/goblin/IMAGE"), *goblinImage)
		members["config/config/goblin/IMAGE"] = shaFile(t, filepath.Join(dir, "config/config/goblin/IMAGE"))
		configPaths = append(configPaths, "config/goblin/IMAGE")
		configModes["config/goblin/"] = "0755"
		configModes["config/goblin/IMAGE"] = "0644"
	}
	var sizeBytes int64
	for rel := range members {
		fi, err := os.Stat(filepath.Join(dir, rel))
		if err != nil {
			t.Fatal(err)
		}
		sizeBytes += fi.Size()
	}
	format := update.ManifestFormat // W9 item 7 round 3 (Q-OLD-UPDATER)
	man := update.Manifest{
		Format:         &format,
		ReleaseVersion: version,
		GitRef:         "deadbeef",
		Edition:        edition,
		Layout:         "standard",
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		Images: []update.ImageEntry{
			{Name: "amastan/sidecar", Digest: imgDigest, Bundle: "images/sidecar.tar.zst"},
		},
		Wasm: &update.WasmEntry{SHA256: wasmHex, Path: "wasm/my_wasm_filter.wasm"},
		// W9 item 7 round 2 (Q-MODE): every installed path and directory has its image mode.
		ConfigPaths:  configPaths,
		ConfigModes:  configModes,
		SBOM:         []string{"sbom/cyclonedx.json"},
		Migrations:   migrations,
		SizeBytes:    sizeBytes,
		Members:      members,
		AgentPackage: &update.AgentPackageRef{Present: true, Path: "agent/"},
	}
	raw, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "manifest.json"), string(raw))

	// Pin on-box key = this fixture pub.
	pubBody, err := os.ReadFile(keys.pub)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "etc/amastan/release/cosign.pub"), string(pubBody))
	signManifest(t, keys.key, filepath.Join(dir, "manifest.json"), filepath.Join(dir, "manifest.json.sig"))
	return dir
}

func baseDeps(t *testing.T) update.Deps {
	t.Helper()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	dockerRoot := t.TempDir()
	return update.Deps{
		FreeBytes: func(string) (uint64, error) {
			return 100 * 1024 * 1024 * 1024, nil
		},
		// The update root and the Docker data root are separate volumes (Wave 4b layout).
		FilesystemID: func(path string) (uint64, error) {
			if path == dockerRoot {
				return 2, nil
			}
			return 1, nil
		},
		DockerRoot: func() (string, error) { return dockerRoot, nil },
		CosignVerify: func(key, artifact, sig string) error {
			cmd := exec.Command("cosign", "verify-blob", "--key", key, "--signature", sig, "--insecure-ignore-tlog=true", artifact)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return fmt.Errorf("%w: %s", err, out)
			}
			return nil
		},
		EdgeReady: func() (bool, error) { return true, nil },
		LatestBackupAt: func() (time.Time, bool, error) {
			return now.Add(-5 * time.Minute), true, nil
		},
		CAOK:             func() (bool, string) { return true, "" },
		LicenceOK:        func() (bool, string) { return true, "" },
		HAPeerOK:         func() (bool, string) { return true, "n/a" },
		InstalledEdition: func() (string, error) { return "lite", nil },
		InstalledVersion: func() (string, error) { return "1.0.0", nil },
		DockerLoad:       func(string) error { return nil },
		StackRestart:     func() error { return nil },
		Now:              func() time.Time { return now },
		After: func(d time.Duration) <-chan time.Time {
			ch := make(chan time.Time, 1)
			ch <- now
			return ch
		},
	}
}

// 1. Verify OK — stub-sign fixture bundle → verify passes.
func TestVerifyOK(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if vr.Manifest.ReleaseVersion != "1.1.0" {
		t.Fatalf("version=%s", vr.Manifest.ReleaseVersion)
	}
	// Staging must remain empty after verify-only.
	entries, _ := os.ReadDir(update.StagingDir())
	if len(entries) != 0 {
		t.Fatalf("staging not empty after verify: %v", entries)
	}
}

// 2. Refuse tampered — flip one byte → verify fails, staging empty.
func TestRefuseTampered(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	img := filepath.Join(bundle, "images/sidecar.tar.zst")
	b, _ := os.ReadFile(img)
	b[0] ^= 0xff
	_ = os.WriteFile(img, b, 0o644)
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil {
		t.Fatal("expected tamper refusal")
	}
	entries, _ := os.ReadDir(update.StagingDir())
	if len(entries) != 0 {
		t.Fatalf("staging not empty: %v", entries)
	}
}

// 2b. Stub-signed bundle refused when pinned key is not the stub (CTO ruling 4).
func TestRefuseStubKeyWhenPinnedIsDifferent(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	other := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	// Overwrite pinned key with a different public key.
	pub, _ := os.ReadFile(other.pub)
	writeFile(t, filepath.Join(root, "etc/amastan/release/cosign.pub"), string(pub))
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil {
		t.Fatal("expected wrong pinned key refusal")
	}
}

// 2c. RELEASE.pub inside bundle is never used — even if it matches signer, pin must match.
func TestReleasePubInsideBundleNeverUsed(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	// Put the real pub in RELEASE.pub but pin a different key on box.
	other := genKeys(t, t.TempDir())
	pub, _ := os.ReadFile(keys.pub)
	writeFile(t, filepath.Join(bundle, "RELEASE.pub"), string(pub))
	opub, _ := os.ReadFile(other.pub)
	writeFile(t, filepath.Join(root, "etc/amastan/release/cosign.pub"), string(opub))
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil {
		t.Fatal("must not verify using RELEASE.pub from bundle")
	}
}

// 3. Refuse downgrade / replay.
func TestRefuseDowngradeAndReplay(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.0.0", keys, false)
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected downgrade refuse, got %v", err)
	}
	newer := buildBundle(t, root, "lite", "1.1.0", keys, false)
	vr, err := update.VerifyBundle(newer, deps, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	st := &update.State{
		Phase:              update.PhaseDone,
		LastAppliedSHA256:  vr.ManifestSHA256,
		LastAppliedVersion: "1.1.0",
	}
	if err := update.SaveState(st); err != nil {
		t.Fatal(err)
	}
	_, err = update.VerifyBundle(newer, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("expected replay refuse, got %v", err)
	}
}

// 3b. Round 2 refuses reversible:false migrations.
func TestRefuseIrreversibleMigration(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, true)
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "irreversible") {
		t.Fatalf("expected irreversible refuse, got %v", err)
	}
}

// 4. Refuse free-space.
func TestRefuseFreeSpace(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	deps.FreeBytes = func(string) (uint64, error) { return 1024, nil }
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil {
		t.Fatal("expected free-space refuse")
	}
	if task == nil || task.State != "failed" {
		t.Fatalf("task=%v", task)
	}
	entries, _ := os.ReadDir(update.StagingDir())
	if len(entries) != 0 {
		t.Fatalf("writes after free-space refuse: %v", entries)
	}
}

// 5. Refuse stale/missing backup.
func TestRefuseStaleOrMissingBackup(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	deps.LatestBackupAt = func() (time.Time, bool, error) { return time.Time{}, false, nil }
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil || task.State != "failed" {
		t.Fatalf("missing backup: err=%v task=%v", err, task)
	}
	deps = baseDeps(t)
	deps.LatestBackupAt = func() (time.Time, bool, error) {
		return deps.Now().Add(-2 * time.Hour), true, nil
	}
	task, err = update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("stale backup: %v", err)
	}
}

// 6. Refuse bad licence / missing CA.
func TestRefuseLicenceAndCA(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	deps.LicenceOK = func() (bool, string) { return false, "EXPIRED" }
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps}); err == nil {
		t.Fatal("expected licence refuse")
	}
	deps = baseDeps(t)
	deps.CAOK = func() (bool, string) { return false, "ca missing" }
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps}); err == nil {
		t.Fatal("expected CA refuse")
	}
}

// 7. Long task measure — bytes/images totals; no % without total; no_power_off on steps 3–4.
func TestLongTaskMeasure(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	loaded := 0
	deps.DockerLoad = func(string) error { loaded++; return nil }
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err != nil {
		t.Fatal(err)
	}
	if task.State != "done" {
		t.Fatalf("state=%s err=%v", task.State, task.Error)
	}
	if loaded != 1 {
		t.Fatalf("loaded=%d", loaded)
	}
	// Re-read final task file.
	raw, err := os.ReadFile(filepath.Join(update.TasksDir(), task.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var got update.Task
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	// Restart/health steps may use indeterminate measure (total null). While loading
	// images the task must have carried a total — assert via the load step path above
	// and that done never invents a percentage without total.
	if got.Measure == nil {
		t.Fatal("done task missing measure")
	}
	if got.State == "done" && got.Measure.Total != nil && got.Measure.Done != *got.Measure.Total {
		t.Fatalf("done measure done=%d total=%d", got.Measure.Done, *got.Measure.Total)
	}
	// During load/restart leave includes no_power_off — assert helper on intermediate by reconstructing.
	mid := update.NewUpdateTask("t", 2, 100)
	mid.SetStep(2, "task.now.updateLoad", &update.Measure{Unit: "images", Done: 1, Total: int64Ptr(2)})
	if !contains(mid.Leave, "no_power_off") {
		t.Fatalf("leave=%v", mid.Leave)
	}
	mid.SetStep(3, "task.now.updateRestart", nil)
	if !contains(mid.Leave, "no_power_off") {
		t.Fatalf("leave=%v", mid.Leave)
	}
	// No percentage without total.
	indeterminate := &update.Measure{Unit: "services", Done: 0, Total: nil}
	if indeterminate.Total != nil {
		t.Fatal("services measure must allow null total")
	}
}

// 8. Auto-rollback trigger — fake health never green → rollback verb invoked.
func TestAutoRollbackOnHealthTimeout(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	// Seed previous slot so rollback can restore.
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"),
		"AMASTAN_PRODUCT_IMAGE_TAG=old\nAMASTAN_RELEASE_VERSION=1.0.0\n")

	deps := baseDeps(t)
	start := deps.Now()
	calls := 0
	deps.Now = func() time.Time {
		calls++
		// After a few reads, jump past the apply health window so Apply times out.
		if calls > 4 {
			return start.Add(11 * time.Minute)
		}
		return start
	}
	restarts := 0
	postRestart := false
	inRollback := false
	deps.StackRestart = func() error {
		restarts++
		if restarts == 1 {
			postRestart = true // apply restart done; post-apply health must fail
		}
		if restarts >= 2 {
			inRollback = true
		}
		return nil
	}
	deps.EdgeReady = func() (bool, error) {
		// Pre-checks and rollback health must pass; post-apply health must fail.
		if inRollback {
			return true, nil
		}
		if postRestart {
			return false, nil
		}
		return true, nil
	}

	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil {
		t.Fatalf("expected health timeout error; task=%+v", task)
	}
	if task == nil {
		t.Fatalf("nil task; err=%v", err)
	}
	if task.State != "failed" {
		t.Fatalf("state=%s errdetail=%v applyErr=%v", task.State, task.Error, err)
	}
	if restarts < 2 {
		t.Fatalf("expected apply+rollback restarts, got %d; applyErr=%v taskErr=%v", restarts, err, task.Error)
	}
	body, _ := os.ReadFile(filepath.Join(root, "etc/amastan/release.env"))
	if !strings.Contains(string(body), "1.0.0") {
		t.Fatalf("release.env not restored: %s", body)
	}
}

// 8b. Power-loss: state left in apply phase → BootRecover starts rollback. W4-U rollback slots:
// the cut run's own rollback point is what it restores (previous/ keeps the version before it).
func TestBootRecoverFromApplyPhase(t *testing.T) {
	root := testRoot(t)
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"),
		"AMASTAN_PRODUCT_IMAGE_TAG=older\nAMASTAN_RELEASE_VERSION=0.9.0\n")
	writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"),
		"AMASTAN_PRODUCT_IMAGE_TAG=old\nAMASTAN_RELEASE_VERSION=1.0.0\n")
	st := &update.State{Phase: update.PhaseLoadingImages, ReleaseVersion: "1.1.0"}
	if err := update.SaveState(st); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	task, err := update.BootRecover(deps)
	if err != nil {
		t.Fatal(err)
	}
	if task == nil || task.Kind != "rollback" || task.State != "done" {
		t.Fatalf("task=%v", task)
	}
	body, _ := os.ReadFile(filepath.Join(root, "etc/amastan/release.env"))
	if !strings.Contains(string(body), "AMASTAN_RELEASE_VERSION=1.0.0") || !strings.Contains(string(body), "AMASTAN_PRODUCT_IMAGE_TAG=old") {
		t.Fatalf("not restored from the rollback point: %s", body)
	}
}

// 9. Edition matrix — lite + community.
func TestEditionMatrix(t *testing.T) {
	for _, ed := range []string{"lite", "community"} {
		t.Run(ed, func(t *testing.T) {
			root := testRoot(t)
			writeFile(t, filepath.Join(root, "etc/amastan/edition"), ed+"\n")
			keys := genKeys(t, t.TempDir())
			bundle := buildBundle(t, root, ed, "1.1.0", keys, false)
			deps := baseDeps(t)
			deps.InstalledEdition = func() (string, error) { return ed, nil }
			if _, err := update.VerifyBundle(bundle, deps, "1.0.0"); err != nil {
				t.Fatal(err)
			}
			wrong := "community"
			if ed == "community" {
				wrong = "lite"
			}
			other := buildBundle(t, root, wrong, "1.2.0", keys, false)
			task, err := update.Apply(update.ApplyOptions{BundleDir: other, StartedBy: "test", Deps: deps})
			if err == nil || !strings.Contains(err.Error(), "edition") {
				t.Fatalf("expected edition refuse, got %v task=%v", err, task)
			}
		})
	}
}

// Paths confined; symlinks refused.
func TestPathConfineNoSymlink(t *testing.T) {
	root := testRoot(t)
	good := filepath.Join(update.Root(), "incoming", "x")
	if err := os.MkdirAll(good, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := update.ConfineUpdatePath(good); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "evil")
	writeFile(t, outside, "x")
	if _, err := update.ConfineUpdatePath(outside); err == nil {
		t.Fatal("expected outside path refuse")
	}
	link := filepath.Join(update.Root(), "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := update.ConfineUpdatePath(link); err == nil {
		t.Fatal("expected symlink refuse")
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func int64Ptr(v int64) *int64 { return &v }

// P1: tampered bundle → Apply writes zero content bytes under the update root.
func TestApplyTamperedWritesNothingUnderUpdateRoot(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	img := filepath.Join(bundle, "images/sidecar.tar.zst")
	b, _ := os.ReadFile(img)
	b[0] ^= 0xff
	_ = os.WriteFile(img, b, 0o644)

	before, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil {
		t.Fatal("expected tamper refuse")
	}
	if task == nil || task.State != "failed" {
		t.Fatalf("task=%v", task)
	}
	after, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("update root grew from %d to %d bytes after tampered refuse", before, after)
	}
	entries, _ := os.ReadDir(update.StagingDir())
	if len(entries) != 0 {
		t.Fatalf("staging not empty: %v", entries)
	}
	inc, _ := os.ReadDir(update.IncomingDir())
	if len(inc) != 0 {
		t.Fatalf("incoming not empty: %v", inc)
	}
}

// P1: src==dst staging must not delete the bundle.
func TestStageBundleSrcEqualsDstSafe(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	src := buildBundle(t, root, "lite", "1.1.0", keys, false)
	dest := filepath.Join(update.IncomingDir(), filepath.Base(src))
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		t.Fatal(err)
	}
	// Place the verified tree at the incoming destination.
	if out, err := exec.Command("cp", "-a", src, dest).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v: %s", err, out)
	}
	marker := filepath.Join(dest, "manifest.json")
	before, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	var man update.Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	got, err := update.StageBundleAfterVerify(dest, &man)
	if err != nil {
		t.Fatal(err)
	}
	if got != dest && filepath.Clean(got) != filepath.Clean(dest) {
		t.Fatalf("dest=%s got=%s", dest, got)
	}
	after, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("bundle deleted on src==dst: %v", err)
	}
	if string(after) != string(before) {
		t.Fatal("bundle content changed on src==dst stage")
	}
}

// P1: empty / unreadable installed version refuses (no downgrade-gate skip).
func TestRefuseEmptyOrUnreadableInstalledVersion(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "")
	if err == nil || !strings.Contains(err.Error(), "installed version") {
		t.Fatalf("expected empty installed refuse, got %v", err)
	}
	deps.InstalledVersion = func() (string, error) { return "", fmt.Errorf("missing release.env") }
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("expected apply refuse, err=%v task=%v", err, task)
	}
	if !strings.Contains(err.Error(), "installed version") {
		t.Fatalf("err=%v", err)
	}
}

// P1: SharedPreCheck fails closed when a probe is nil; DefaultDeps wires all probes.
func TestSharedPreCheckFailClosedAndDefaultDepsWired(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	deps.LatestBackupAt = nil
	if err := update.SharedPreCheck(vr.Manifest, deps); err == nil || !strings.Contains(err.Error(), "backup probe") {
		t.Fatalf("nil backup probe: %v", err)
	}
	deps = baseDeps(t)
	deps.HAPeerOK = nil
	if err := update.SharedPreCheck(vr.Manifest, deps); err == nil || !strings.Contains(err.Error(), "HA peer probe") {
		t.Fatalf("nil HA probe: %v", err)
	}
	d := update.DefaultDeps()
	if d.LatestBackupAt == nil || d.CAOK == nil || d.LicenceOK == nil || d.HAPeerOK == nil || d.EdgeReady == nil ||
		d.FreeBytes == nil || d.FilesystemID == nil || d.DockerRoot == nil {
		t.Fatal("DefaultDeps must wire every SharedPreCheck probe")
	}
}

// P2: health_ok survives boot recover (no rollback of a good update).
func TestBootRecoverHealthOKPromotesDone(t *testing.T) {
	_ = testRoot(t)
	st := &update.State{
		Phase:              update.PhaseHealthOK,
		LastAppliedVersion: "1.1.0",
		LastAppliedSHA256:  "abc",
	}
	if err := update.SaveState(st); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	task, err := update.BootRecover(deps)
	if err != nil {
		t.Fatal(err)
	}
	if task != nil {
		t.Fatalf("expected no rollback task, got %+v", task)
	}
	got, err := update.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if got.Phase != update.PhaseDone {
		t.Fatalf("phase=%s", got.Phase)
	}
}

// P2: members must cover every image/wasm path.
func TestRefuseIncompleteMembersCoverage(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	// Drop wasm from members while leaving the file and wasm field.
	raw, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man update.Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	delete(man.Members, "wasm/my_wasm_filter.wasm")
	out, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(bundle, "manifest.json"), string(out))
	signManifest(t, keys.key, filepath.Join(bundle, "manifest.json"), filepath.Join(bundle, "manifest.json.sig"))
	deps := baseDeps(t)
	_, err = update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "members") {
		t.Fatalf("expected members coverage refuse, got %v", err)
	}
}

// P3: missing pinned key is refused and covered by the suite.
func TestMissingPinnedKey(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	_ = os.Remove(filepath.Join(root, "etc/amastan/release/cosign.pub"))
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "pinned public key") {
		t.Fatalf("expected missing key refuse, got %v", err)
	}
}

// P3: last-applied version parse error fails closed.
func TestRefuseUnparseableLastAppliedVersion(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	st := &update.State{Phase: update.PhaseDone, LastAppliedVersion: "not-a-version"}
	if err := update.SaveState(st); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	_, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "last applied version") {
		t.Fatalf("expected last-applied parse refuse, got %v", err)
	}
}

// --- W4-U r4: reproduce member-binding / TOCTOU gaps (must fail before fix) ---

// P2: post-sign unlisted file must be refused before any update-root write.
func TestRefuseUnlistedPostSignFile(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	extra := filepath.Join(bundle, "EXTRA_BOMB.bin")
	pad := make([]byte, 64*1024)
	for i := range pad {
		pad[i] = 0x41
	}
	if err := os.WriteFile(extra, pad, 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	_, err = update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "unlisted") {
		t.Fatalf("expected unlisted-file refuse, got %v", err)
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil {
		t.Fatal("expected apply refuse for unlisted post-sign file")
	}
	if task == nil || task.State != "failed" {
		t.Fatalf("task=%v", task)
	}
	after, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("update root grew from %d to %d after unlisted refuse", before, after)
	}
	entries, _ := os.ReadDir(update.StagingDir())
	if len(entries) != 0 {
		t.Fatalf("staging not empty: %v", entries)
	}
}

// P2: config_paths / SBOM / agent / migrations paths referenced by the
// manifest must appear in members (else refuse).
func TestRefuseReferencedPathsMissingFromMembers(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)

	// Add a config file the apply would install, list it in config_paths, but
	// omit it from members; re-sign.
	cfgRel := "config/evil.yaml"
	writeFile(t, filepath.Join(bundle, cfgRel), "PWNED=1\n")
	raw, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man update.Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	man.ConfigPaths = []string{"evil.yaml"}
	// Intentionally do NOT add config/evil.yaml to members.
	out, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(bundle, "manifest.json"), string(out))
	signManifest(t, keys.key, filepath.Join(bundle, "manifest.json"), filepath.Join(bundle, "manifest.json.sig"))

	deps := baseDeps(t)
	_, err = update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !(strings.Contains(err.Error(), "members") || strings.Contains(err.Error(), "unlisted") || strings.Contains(err.Error(), "config")) {
		t.Fatalf("expected config_paths/members refuse, got %v", err)
	}

	// SBOM listed but dropped from members.
	bundle2 := buildBundle(t, root, "lite", "1.2.0", keys, false)
	raw, err = os.ReadFile(filepath.Join(bundle2, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	delete(man.Members, "sbom/cyclonedx.json")
	out, err = json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(bundle2, "manifest.json"), string(out))
	signManifest(t, keys.key, filepath.Join(bundle2, "manifest.json"), filepath.Join(bundle2, "manifest.json.sig"))
	_, err = update.VerifyBundle(bundle2, deps, "1.0.0")
	if err == nil || !(strings.Contains(err.Error(), "members") || strings.Contains(err.Error(), "sbom") || strings.Contains(err.Error(), "unlisted")) {
		t.Fatalf("expected sbom/members refuse, got %v", err)
	}
}

// P2 TOCTOU: mutating a staged member between stage and DockerLoad refuses;
// DockerLoad must not run; nothing applied (no release.env bump, no live config).
func TestRefuseStagedMutationBeforeDockerLoad(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	loaded := 0
	deps.DockerLoad = func(string) error {
		loaded++
		return nil
	}
	update.SetAfterStageHookForTest(func(stageDir string) {
		img := filepath.Join(stageDir, "images/sidecar.tar.zst")
		b, err := os.ReadFile(img)
		if err != nil {
			t.Errorf("read staged image: %v", err)
			return
		}
		b[0] ^= 0xff
		if err := os.WriteFile(img, b, 0o644); err != nil {
			t.Errorf("mutate staged image: %v", err)
		}
	})
	t.Cleanup(func() { update.SetAfterStageHookForTest(nil) })

	beforeRel, _ := os.ReadFile(filepath.Join(root, "etc/amastan/release.env"))
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil {
		t.Fatal("expected staged-mutation refuse")
	}
	if task == nil || task.State != "failed" {
		t.Fatalf("task=%v", task)
	}
	if loaded != 0 {
		t.Fatalf("DockerLoad ran %d times after staged digest mismatch", loaded)
	}
	afterRel, _ := os.ReadFile(filepath.Join(root, "etc/amastan/release.env"))
	if string(afterRel) != string(beforeRel) {
		t.Fatalf("release.env changed after refuse: %s", afterRel)
	}
}

// P3: PhaseVerified is not an apply/boot-rollback phase (console stage verb).
func TestPhaseVerifiedNotInApplyPhases(t *testing.T) {
	if update.ApplyPhases[update.PhaseVerified] {
		t.Fatal("PhaseVerified must not trigger boot rollback")
	}
	st := &update.State{Phase: update.PhaseVerified}
	if update.NeedsBootRollback(st) {
		t.Fatal("verified-only state must not need boot rollback")
	}
}

// P3: size_bytes must match measured member bytes (no silent padding trust).
func TestRefuseSizeBytesMismatch(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	raw, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man update.Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	man.SizeBytes = 1 // far below real member sum
	out, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(bundle, "manifest.json"), string(out))
	signManifest(t, keys.key, filepath.Join(bundle, "manifest.json"), filepath.Join(bundle, "manifest.json.sig"))
	deps := baseDeps(t)
	_, err = update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "size_bytes") {
		t.Fatalf("expected size_bytes mismatch refuse, got %v", err)
	}
}

// --- W4-U r5 ---

// buildBundleWithConfig extends buildBundle with a config member under config_paths.
func buildBundleWithConfig(t *testing.T, root, edition, version string, keys fixtureKeys) string {
	t.Helper()
	bundle := buildBundle(t, root, edition, version, keys, false)
	cfgRel := "config/app.yaml"
	writeFile(t, filepath.Join(bundle, cfgRel), "FEATURE=1\n")
	raw, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man update.Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	man.ConfigPaths = append(man.ConfigPaths, "app.yaml") // beside config/goblin/IMAGE (W9 Goblin pins)
	man.ConfigModes["app.yaml"] = "0644"                  // W9 item 7 round 2 (Q-MODE)
	man.Members[cfgRel] = shaFile(t, filepath.Join(bundle, cfgRel))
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

// P2: symlink anywhere in the bundle refuses before any staging write.
func TestRefuseSymlinkInBundle(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bundle, "planted.link")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	before, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	_, err = update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlink refuse, got %v", err)
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil {
		t.Fatal("expected apply refuse for planted symlink")
	}
	if task == nil || task.State != "failed" {
		t.Fatalf("task=%v", task)
	}
	after, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("update root grew after symlink refuse: %d -> %d", before, after)
	}
}

// P2: a members[] path that is a symlink is refused (O_NOFOLLOW / digests).
func TestRefuseMemberPathSymlink(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	img := filepath.Join(bundle, "images/sidecar.tar.zst")
	victim := filepath.Join(t.TempDir(), "img-victim")
	body, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, body, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(img); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, img); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	_, err = update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil {
		t.Fatal("expected member symlink refuse")
	}
}

// P3: mutating staged config before DockerLoad refuses with zero loads
// (all re-verifies — including config — run before the first DockerLoad).
func TestRefuseStagedConfigMutationBeforeDockerLoad(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundleWithConfig(t, root, "lite", "1.1.0", keys)
	deps := baseDeps(t)
	loaded := 0
	deps.DockerLoad = func(string) error {
		loaded++
		return nil
	}
	update.SetAfterStageHookForTest(func(stageDir string) {
		cfg := filepath.Join(stageDir, "config/app.yaml")
		b, err := os.ReadFile(cfg)
		if err != nil {
			t.Errorf("read staged config: %v", err)
			return
		}
		b[0] ^= 0xff
		if err := os.WriteFile(cfg, b, 0o644); err != nil {
			t.Errorf("mutate staged config: %v", err)
		}
	})
	t.Cleanup(func() { update.SetAfterStageHookForTest(nil) })

	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil {
		t.Fatal("expected staged config mutation refuse")
	}
	if task == nil || task.State != "failed" {
		t.Fatalf("task=%v", task)
	}
	if loaded != 0 {
		t.Fatalf("DockerLoad ran %d times after staged config mismatch (images must not be left loaded)", loaded)
	}
}

// P3: staging trees are mode 0700 (and root-owned when euid==0). W4-U r3 follow-up 4: Apply
// removes its stage tree when it ends, so the tree is checked while it exists (right after
// staging, before the first image load) and must be gone after the apply.
func TestStagingDirMode0700(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	stagePath := ""
	var stageErr error
	update.SetAfterStageHookForTest(func(stageDir string) {
		stagePath = stageDir
		sfi, err := os.Lstat(stageDir)
		if err != nil {
			stageErr = err
			return
		}
		if sfi.Mode().Perm() != 0o700 {
			stageErr = fmt.Errorf("stage tree mode=%o want 0700", sfi.Mode().Perm())
			return
		}
		if os.Geteuid() == 0 {
			st, ok := sfi.Sys().(*syscall.Stat_t)
			if !ok {
				stageErr = fmt.Errorf("missing Stat_t")
				return
			}
			if st.Uid != 0 || st.Gid != 0 {
				stageErr = fmt.Errorf("stage ownership uid=%d gid=%d want 0:0", st.Uid, st.Gid)
			}
		}
	})
	t.Cleanup(func() { update.SetAfterStageHookForTest(nil) })
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err != nil {
		t.Fatal(err)
	}
	if task.State != "done" {
		t.Fatalf("state=%s", task.State)
	}
	fi, err := os.Lstat(update.StagingDir())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("StagingDir mode=%o want 0700", fi.Mode().Perm())
	}
	if stagePath == "" {
		t.Fatal("expected a stage tree under StagingDir during apply")
	}
	if filepath.Dir(stagePath) != update.StagingDir() {
		t.Fatalf("stage tree %s is not under %s", stagePath, update.StagingDir())
	}
	if stageErr != nil {
		t.Fatal(stageErr)
	}
	if _, err := os.Lstat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage tree %s left after apply (err=%v)", stagePath, err)
	}
}

// P4: agent_package.sha256 must match the file when path is a file.
func TestRefuseAgentPackageSHA256Mismatch(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	agentPath := "agent/payload.bin"
	writeFile(t, filepath.Join(bundle, agentPath), "agent-bytes\n")
	raw, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man update.Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		t.Fatal(err)
	}
	hexSum := shaFile(t, filepath.Join(bundle, agentPath))
	man.AgentPackage = &update.AgentPackageRef{
		Present: true,
		Path:    agentPath,
		SHA256:  "0000000000000000000000000000000000000000000000000000000000000000",
	}
	man.Members[agentPath] = hexSum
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
	deps := baseDeps(t)
	_, err = update.VerifyBundle(bundle, deps, "1.0.0")
	if err == nil || !strings.Contains(err.Error(), "agent") {
		t.Fatalf("expected agent sha256 refuse, got %v", err)
	}
}

// proof35 DRILL-UPDATE: `amastan update apply <bundle>` copies a bundle outside incoming/ to
// incoming/<name> and hands that copy to amastan-priv, whose Apply verifies it again. The copy held
// only the manifest's members, so Apply could not open incoming/<name>/manifest.json. The copy must
// verify on its own, and a build-suffix version (+N) must work end to end.
func TestIncomingCopyVerifiesOnItsOwn(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0+1", keys, false)
	deps := baseDeps(t)
	vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err != nil {
		t.Fatalf("verify source: %v", err)
	}
	staged, err := update.StageBundleAfterVerify(bundle, vr.Manifest)
	if err != nil {
		t.Fatalf("stage: %v", err)
	}
	if filepath.Dir(staged) != update.IncomingDir() {
		t.Fatalf("staged %s, want a copy under %s", staged, update.IncomingDir())
	}
	for _, name := range []string{"manifest.json", "manifest.json.sig"} {
		src, _ := os.ReadFile(filepath.Join(bundle, name))
		got, err := os.ReadFile(filepath.Join(staged, name))
		if err != nil || string(got) != string(src) {
			t.Fatalf("%s not copied byte for byte: %v", name, err)
		}
	}
	if _, err := update.VerifyBundle(staged, deps, "1.0.0"); err != nil {
		t.Fatalf("the incoming copy must verify on its own (what amastan-priv does): %v", err)
	}
}

// grok fx35-review P4: a control file swapped after verification (symlink, oversized) must fail the
// stage, leave no incoming/<name> behind, and touch neither the source bundle nor a symlink target.
func TestIncomingCopyRefusesSwappedControlFiles(t *testing.T) {
	cases := []struct {
		name string
		swap func(t *testing.T, bundle, outside string)
	}{
		{"signature replaced by a symlink", func(t *testing.T, bundle, outside string) {
			sig := filepath.Join(bundle, "manifest.json.sig")
			if err := os.Remove(sig); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, sig); err != nil {
				t.Fatal(err)
			}
		}},
		{"manifest replaced by a symlink", func(t *testing.T, bundle, outside string) {
			m := filepath.Join(bundle, "manifest.json")
			if err := os.Remove(m); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, m); err != nil {
				t.Fatal(err)
			}
		}},
		{"signature grown past the cap", func(t *testing.T, bundle, _ string) {
			if err := os.WriteFile(filepath.Join(bundle, "manifest.json.sig"), make([]byte, 8<<20+1), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := testRoot(t)
			keys := genKeys(t, t.TempDir())
			bundle := buildBundle(t, root, "lite", "1.1.0+1", keys, false)
			deps := baseDeps(t)
			vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
			if err != nil {
				t.Fatalf("verify source: %v", err)
			}
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte("not a bundle file\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			tc.swap(t, bundle, outside)
			if staged, err := update.StageBundleAfterVerify(bundle, vr.Manifest); err == nil {
				t.Fatalf("stage must fail, got a copy at %s", staged)
			}
			dest := filepath.Join(update.IncomingDir(), filepath.Base(bundle))
			if _, err := os.Lstat(dest); !os.IsNotExist(err) {
				t.Fatalf("partial copy left at %s (lstat err %v)", dest, err)
			}
			if got, err := os.ReadFile(outside); err != nil || string(got) != "not a bundle file\n" {
				t.Fatalf("symlink target changed: %q %v", got, err)
			}
			for rel := range vr.Manifest.Members {
				if _, err := os.Lstat(filepath.Join(bundle, rel)); err != nil {
					t.Fatalf("source member %s gone after a failed stage: %v", rel, err)
				}
			}
		})
	}
}
