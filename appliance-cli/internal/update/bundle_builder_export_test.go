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
	out := t.TempDir()
	cmd := exec.Command(filepath.Join(repo, "scripts/release/build-update-bundle.sh"),
		"--export-dir", export, "--out", out, "--edition", "lite", "--release-version", "1.1.0",
		"--git-ref", "abc123", "--key", keys.key)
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
		"--export-dir", export, "--out", t.TempDir(), "--edition", "lite", "--release-version", "1.1.0",
		"--git-ref", "abc123")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "missing from the export") {
		t.Fatalf("a missing export file must stop the builder: err=%v out=%s", err, out)
	}
}
