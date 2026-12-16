package update_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// A zero-byte image file listed in the export manifest is a broken export (an interrupted
// docker save | zstd). The builder hashed and signed it as if it were an image; it must refuse it.
func TestBundleBuilderRefusesZeroByteListedImage(t *testing.T) {
	keys := genKeys(t, t.TempDir())
	export := t.TempDir()
	writeFile(t, filepath.Join(export, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
	writeFile(t, filepath.Join(export, "redis_8-alpine.tar.zst"), "")
	raw, _ := json.Marshal(map[string]any{"bundle_format": 2, "images": []map[string]any{
		{"image": "amastan/sidecar:abc123", "bundle": "amastan_sidecar_abc123.tar.zst", "digest": "tag:abc123"},
		{"image": "redis:8-alpine", "bundle": "redis_8-alpine.tar.zst", "digest": "tag:8-alpine"},
	}})
	writeFile(t, filepath.Join(export, "manifest.json"), string(raw))
	bundle, out, err := runBundleBuilder(t, export, "--key", keys.key)
	if err == nil {
		t.Fatalf("a zero-byte listed image was bundled (%s): %s", bundle, out)
	}
	if !strings.Contains(string(out), "redis_8-alpine.tar.zst") || !strings.Contains(string(out), "0 bytes") {
		t.Fatalf("refusal must name the empty file and say it is 0 bytes: %s", out)
	}
}

// Two export rows naming the same bundle file (also as images/<file>) for the same image gave two
// image rows in the bundle manifest, so the updater would docker-load one tarball twice. One row.
func TestBundleBuilderDedupesDuplicateBundleBasename(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	pubBody, err := os.ReadFile(keys.pub)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "etc/amastan/release/cosign.pub"), string(pubBody))
	export := t.TempDir()
	writeFile(t, filepath.Join(export, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
	raw, _ := json.Marshal(map[string]any{"bundle_format": 2, "images": []map[string]any{
		{"image": "amastan/sidecar:abc123", "bundle": "amastan_sidecar_abc123.tar.zst", "digest": "tag:abc123"},
		{"image": "amastan/sidecar:abc123", "bundle": "images/amastan_sidecar_abc123.tar.zst", "digest": "tag:abc123"},
	}})
	writeFile(t, filepath.Join(export, "manifest.json"), string(raw))
	bundle, out, err := runBundleBuilder(t, export, "--key", keys.key)
	if err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	vr, err := update.VerifyBundle(bundle, baseDeps(t), "1.0.0")
	if err != nil {
		t.Fatalf("built bundle must verify: %v", err)
	}
	if len(vr.Manifest.Images) != 1 {
		t.Fatalf("duplicate bundle basename gave %d image rows, want 1: %+v", len(vr.Manifest.Images), vr.Manifest.Images)
	}
	if img := vr.Manifest.Images[0]; img.Name != "amastan/sidecar:abc123" || img.Bundle != "images/amastan_sidecar_abc123.tar.zst" {
		t.Fatalf("image row = %+v", img)
	}
}

// The same bundle file claimed by two different image names is ambiguous: refuse it rather than
// guess which name the tarball carries.
func TestBundleBuilderRefusesOneBundleForTwoImages(t *testing.T) {
	export := t.TempDir()
	writeFile(t, filepath.Join(export, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
	raw, _ := json.Marshal(map[string]any{"bundle_format": 2, "images": []map[string]any{
		{"image": "amastan/sidecar:abc123", "bundle": "amastan_sidecar_abc123.tar.zst"},
		{"image": "amastan/ai-guard:abc123", "bundle": "amastan_sidecar_abc123.tar.zst"},
	}})
	writeFile(t, filepath.Join(export, "manifest.json"), string(raw))
	bundle, out, err := runBundleBuilder(t, export)
	if err == nil {
		t.Fatalf("one bundle file for two images was accepted (%s): %s", bundle, out)
	}
	if !strings.Contains(string(out), "two images") {
		t.Fatalf("refusal must say the bundle file is claimed by two images: %s", out)
	}
}
