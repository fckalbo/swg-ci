package update_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// The release-side builder (scripts/release/build-update-bundle.sh) fed what export-images.sh really writes
// (bundle_format 2, scripts/release/lib-export-image-bundle.py: "image", a bare "bundle" file name, and a
// "digest" that is a registry digest, "tag:<tag>" or null). Its own shell test used invented fields
// ("name", "images/..." bundles, file-hash digests), so a real export crashed the builder (KeyError 'name')
// and no bundle could be built from a release export. Here the built bundle must pass the updater's checks.
func TestBundleBuilderOnRealExportFormatVerifies(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	pubBody, err := os.ReadFile(keys.pub)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "etc/amastan/release/cosign.pub"), string(pubBody))

	export := t.TempDir()
	writeFile(t, filepath.Join(export, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
	writeFile(t, filepath.Join(export, "redis_8-alpine_7958cfbb9d15.tar.zst"), "image-bytes-redis")
	exportManifest := map[string]any{
		"generated_at":  "2026-12-16T11:47:26Z",
		"git_ref":       "abc123",
		"layout":        "community-standard-lite",
		"bundle_format": 2,
		"image_count":   2,
		"images": []map[string]any{
			{"image": "amastan/sidecar:abc123", "bundle": "amastan_sidecar_abc123.tar.zst", "digest": "tag:abc123",
				"size_bytes": 19, "services": []string{"sidecar-a"}, "source": "compose",
				"image_id": "sha256:84ea317a1025ca4ee867994f2fa131e9780daddd1eecdb92a9c5f1c779a35b80"},
			{"image": "redis:8-alpine@sha256:7958cfbb9d15aa2c1a6a2c7d0e3b1f4c5d6e7f8091a2b3c4d5e6f708192a3b4c",
				"bundle":     "redis_8-alpine_7958cfbb9d15.tar.zst",
				"digest":     "sha256:7958cfbb9d15aa2c1a6a2c7d0e3b1f4c5d6e7f8091a2b3c4d5e6f708192a3b4c",
				"size_bytes": 17, "services": []string{"redis"}, "source": "compose"},
		},
	}
	raw, _ := json.MarshalIndent(exportManifest, "", " ")
	writeFile(t, filepath.Join(export, "manifest.json"), string(raw))

	repo := filepath.Clean(filepath.Join("..", "..", ".."))
	requireLiteRefused(t, export) // W9 item 7 round 2, Q-LITE: was a Lite build
	out := t.TempDir()
	cmd := exec.Command(filepath.Join(repo, "scripts/release/build-update-bundle.sh"),
		"--export-dir", export, "--out", out, "--edition", "community", "--release-version", "1.1.0",
		"--git-ref", "abc123", "--base-ref", testBaseRef(t, repo), "--key", keys.key)
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
	stdout, err := cmd.Output()
	if err != nil {
		var stderr []byte
		if ee, ok := err.(*exec.ExitError); ok {
			stderr = ee.Stderr
		}
		t.Fatalf("build-update-bundle on a real-format export: %v: %s", err, stderr)
	}
	lines := strings.Split(strings.TrimSpace(string(stdout)), "\n")
	bundle := lines[len(lines)-1]

	vr, err := update.VerifyBundle(bundle, baseDeps(t), "1.0.0")
	if err != nil {
		t.Fatalf("built bundle must verify: %v", err)
	}
	got := map[string]update.ImageEntry{}
	for _, img := range vr.Manifest.Images {
		got[img.Name] = img
	}
	for name, file := range map[string]string{
		"amastan/sidecar:abc123": "amastan_sidecar_abc123.tar.zst",
		"redis:8-alpine@sha256:7958cfbb9d15aa2c1a6a2c7d0e3b1f4c5d6e7f8091a2b3c4d5e6f708192a3b4c": "redis_8-alpine_7958cfbb9d15.tar.zst",
	} {
		img, ok := got[name]
		if !ok {
			t.Fatalf("image %s missing from the bundle manifest: %+v", name, vr.Manifest.Images)
		}
		if img.Bundle != "images/"+file {
			t.Fatalf("%s bundle = %q", name, img.Bundle)
		}
		if want := "sha256:" + shaFile(t, filepath.Join(bundle, "images", file)); img.Digest != want {
			t.Fatalf("%s digest = %s, want the file hash %s", name, img.Digest, want)
		}
	}
	if len(vr.Manifest.Images) != 2 {
		t.Fatalf("images = %+v", vr.Manifest.Images)
	}

	// An export manifest naming a file the export does not hold must stop the builder.
	if err := os.Remove(filepath.Join(export, "redis_8-alpine_7958cfbb9d15.tar.zst")); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(filepath.Join(repo, "scripts/release/build-update-bundle.sh"),
		"--export-dir", export, "--out", t.TempDir(), "--edition", "community", "--release-version", "1.1.0",
		"--git-ref", "abc123", "--base-ref", testBaseRef(t, repo))
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "missing from the export") {
		t.Fatalf("a missing export file must stop the builder: err=%v out=%s", err, out)
	}
}

// testBaseRef is a base release this checkout can resolve (its HEAD), for the builder tests that
// test something else (ruling W9-1 BASE-REF-TESTS): the default base, scripts/release/update-base-ref,
// is a private commit that a public or shallow copy does not hold.
func testBaseRef(t *testing.T, repo string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repo, "rev-parse", "--verify", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD in %s: %v", repo, err)
	}
	return strings.TrimSpace(string(out))
}

// requireLiteRefused: W9 item 7 round 2, Q-LITE (fail closed). A Lite bundle is refused while the
// frozen Lite list misses a file the Lite compose reaches (lite_frozen_incomplete), before anything
// is built; the builder tests that used a Lite bundle check that, then build a Community one.
func requireLiteRefused(t *testing.T, export string, extraArgs ...string) {
	t.Helper()
	repo := filepath.Clean(filepath.Join("..", "..", ".."))
	out := t.TempDir()
	args := append([]string{"--export-dir", export, "--out", out, "--edition", "lite", "--release-version", "1.1.0",
		"--git-ref", "abc123", "--base-ref", testBaseRef(t, repo)}, extraArgs...)
	cmd := exec.Command(filepath.Join(repo, "scripts/release/build-update-bundle.sh"), args...)
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
	combined, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(combined), "lite_frozen_incomplete:") {
		t.Fatalf("a Lite bundle must be refused (lite_frozen_incomplete): err=%v\n%s", err, combined)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Fatalf("the refused Lite build wrote %d entries into --out", len(entries))
	}
}

func runBundleBuilder(t *testing.T, export string, extraArgs ...string) (string, []byte, error) {
	t.Helper()
	requireLiteRefused(t, export, extraArgs...)
	repo := filepath.Clean(filepath.Join("..", "..", ".."))
	out := t.TempDir()
	args := append([]string{"--export-dir", export, "--out", out, "--edition", "community", "--release-version", "1.1.0",
		"--git-ref", "abc123", "--base-ref", testBaseRef(t, repo)}, extraArgs...)
	cmd := exec.Command(filepath.Join(repo, "scripts/release/build-update-bundle.sh"), args...)
	cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
	combined, err := cmd.CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(combined)), "\n")
	return lines[len(lines)-1], combined, err
}

// An export directory can hold tarballs the export manifest does not list (an earlier export, a stray
// file). The builder copied the whole directory and hashed every file into members, so an unlisted
// tarball was signed into the bundle. Only listed files may be copied and signed, in both export layouts.
func TestBundleBuilderSignsOnlyListedImages(t *testing.T) {
	keys := genKeys(t, t.TempDir())
	for _, layout := range []string{"flat", "images-dir"} {
		t.Run(layout, func(t *testing.T) {
			export := t.TempDir()
			imgDir := export
			if layout == "images-dir" {
				imgDir = filepath.Join(export, "images")
			}
			writeFile(t, filepath.Join(imgDir, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
			writeFile(t, filepath.Join(imgDir, "stray_unlisted.tar.zst"), "not-in-the-export-manifest")
			writeFile(t, filepath.Join(imgDir, "notes.txt"), "not an image either")
			raw, _ := json.Marshal(map[string]any{"bundle_format": 2, "images": []map[string]any{
				{"image": "amastan/sidecar:abc123", "bundle": "amastan_sidecar_abc123.tar.zst", "digest": "tag:abc123"},
			}})
			writeFile(t, filepath.Join(export, "manifest.json"), string(raw))

			bundle, out, err := runBundleBuilder(t, export, "--key", keys.key)
			if err != nil {
				t.Fatalf("build: %v: %s", err, out)
			}
			for _, f := range []string{"stray_unlisted.tar.zst", "notes.txt"} {
				if _, err := os.Stat(filepath.Join(bundle, "images", f)); err == nil {
					t.Errorf("unlisted %s copied into the bundle", f)
				}
			}
			var man update.Manifest
			body, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(body, &man); err != nil {
				t.Fatal(err)
			}
			var imageMembers []string
			for rel := range man.Members {
				if strings.HasPrefix(rel, "images/") {
					imageMembers = append(imageMembers, rel)
				}
			}
			if len(imageMembers) != 1 || imageMembers[0] != "images/amastan_sidecar_abc123.tar.zst" {
				t.Fatalf("signed image members = %v, want only images/amastan_sidecar_abc123.tar.zst", imageMembers)
			}
			if len(man.Images) != 1 {
				t.Fatalf("manifest images = %+v", man.Images)
			}
		})
	}
}

// An export manifest that lists no images is a broken export: the builder must refuse it, not fall back to
// signing whatever tarballs sit in the directory.
func TestBundleBuilderRefusesExportManifestWithoutImages(t *testing.T) {
	for name, body := range map[string]string{
		"empty list":   `{"bundle_format": 2, "images": []}`,
		"null list":    `{"bundle_format": 2, "images": null}`,
		"missing list": `{"bundle_format": 2}`,
	} {
		t.Run(name, func(t *testing.T) {
			export := t.TempDir()
			writeFile(t, filepath.Join(export, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
			writeFile(t, filepath.Join(export, "manifest.json"), body)
			bundle, out, err := runBundleBuilder(t, export)
			if err == nil {
				t.Fatalf("export manifest %s: builder succeeded (%s): %s", body, bundle, out)
			}
			if !strings.Contains(string(out), "lists no images") {
				t.Fatalf("refusal must say the manifest lists no images: %s", out)
			}
		})
	}
}

// Ruling W9-1 BASE-REF-TESTS: the builder refuses a base release git cannot resolve, before it
// builds anything. Every ref here is unresolvable in any checkout, public, shallow or private.
func TestBundleBuilderRefusesAnUnresolvableBaseRef(t *testing.T) {
	keys := genKeys(t, t.TempDir())
	export := t.TempDir()
	writeFile(t, filepath.Join(export, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
	raw, _ := json.Marshal(map[string]any{"bundle_format": 2, "git_ref": "abc123", "images": []map[string]any{
		{"image": "amastan/sidecar:abc123", "bundle": "amastan_sidecar_abc123.tar.zst", "digest": "tag:abc123"}}})
	writeFile(t, filepath.Join(export, "manifest.json"), string(raw))
	repo := filepath.Clean(filepath.Join("..", "..", ".."))
	for _, ref := range []string{"0000000000000000000000000000000000000001", "no-such-release-ref", "HEAD~100000"} {
		t.Run(ref, func(t *testing.T) {
			out := t.TempDir()
			cmd := exec.Command(filepath.Join(repo, "scripts/release/build-update-bundle.sh"),
				"--export-dir", export, "--out", out, "--edition", "lite", "--release-version", "1.1.0",
				"--git-ref", "abc123", "--base-ref", ref, "--key", keys.key)
			cmd.Env = append(os.Environ(), "COSIGN_PASSWORD=w4u-test-only")
			combined, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(combined), "base_ref_required: git cannot resolve the base release "+ref) {
				t.Fatalf("an unresolvable base must stop the build: err=%v\n%s", err, combined)
			}
			if entries, _ := os.ReadDir(out); len(entries) != 0 {
				t.Fatalf("the refused build wrote %d entries into --out", len(entries))
			}
		})
	}
}
