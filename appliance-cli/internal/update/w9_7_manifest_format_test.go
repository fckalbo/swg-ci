package update_test

// W9 item 7 round 3, Q-OLD-UPDATER (RULINGS (CTO) W9 ITEM 7 ROUND 2): the signed manifest carries a
// required format number (manifest_format), and the updater parses it strictly: a field it does
// not know, a missing format and a format it does not know are each refused with a named reason;
// the current format is accepted. The format is set through the manifest JSON, so these tests
// build before the field exists.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// w97CurrentManifestFormat is the format this updater reads and the builder writes.
const w97CurrentManifestFormat = 1

// w97FormatBundle is w97Bundle (every mode placed) with the manifest JSON edited, re-signed: the
// signature is good, so only the parse can refuse it.
func w97FormatBundle(t *testing.T, root string, edit func(man map[string]any)) string {
	t.Helper()
	keys := genKeys(t, t.TempDir())
	bundle := buildBundleWithConfigs(t, root, "1.2.0", keys, w97Configs)
	path := filepath.Join(bundle, "manifest.json")
	var man map[string]any
	if err := json.Unmarshal([]byte(readText(t, path)), &man); err != nil {
		t.Fatal(err)
	}
	man["config_modes"] = w97Modes()
	man["manifest_format"] = w97CurrentManifestFormat
	edit(man)
	out, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(out))
	signManifest(t, keys.key, path, filepath.Join(bundle, "manifest.json.sig"))
	return bundle
}

// w97RequireRefused: both the plain parse (LoadManifest) and the verify gate refuse with reason.
func w97RequireRefused(t *testing.T, root, bundle, reason string) {
	t.Helper()
	if _, _, err := update.LoadManifest(filepath.Join(bundle, "manifest.json")); err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("LoadManifest must refuse (%s): %v", reason, err)
	}
	if _, err := update.VerifyBundle(bundle, onN(t, root), "1.0.0"); err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("VerifyBundle must refuse (%s): %v", reason, err)
	}
}

func TestW97TheCurrentManifestFormatIsAccepted(t *testing.T) {
	root := testRoot(t)
	bundle := w97FormatBundle(t, root, func(map[string]any) {})
	if _, _, err := update.LoadManifest(filepath.Join(bundle, "manifest.json")); err != nil {
		t.Fatalf("format %d must parse: %v", w97CurrentManifestFormat, err)
	}
	if _, err := update.VerifyBundle(bundle, onN(t, root), "1.0.0"); err != nil {
		t.Fatalf("format %d must verify: %v", w97CurrentManifestFormat, err)
	}
}

func TestW97AManifestWithoutAFormatIsRefused(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"absent": func(man map[string]any) { delete(man, "manifest_format") },
		"null":   func(man map[string]any) { man["manifest_format"] = nil },
	} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			w97RequireRefused(t, root, w97FormatBundle(t, root, edit), "manifest_format_missing")
		})
	}
}

func TestW97AManifestOfAnUnknownFormatIsRefused(t *testing.T) {
	for name, value := range map[string]any{"zero": 0, "next": 2, "far": 999, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			bundle := w97FormatBundle(t, root, func(man map[string]any) { man["manifest_format"] = value })
			w97RequireRefused(t, root, bundle, "manifest_format_unknown")
		})
	}
	t.Run("not a number", func(t *testing.T) {
		root := testRoot(t)
		bundle := w97FormatBundle(t, root, func(man map[string]any) { man["manifest_format"] = "1" })
		w97RequireRefused(t, root, bundle, "manifest_format")
	})
}

func TestW97AManifestWithAnUnknownFieldIsRefused(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"top level": func(man map[string]any) { man["w97_surprise"] = true },
		"in an image": func(man map[string]any) {
			man["images"].([]any)[0].(map[string]any)["w97_surprise"] = "x"
		},
		"in the wasm entry": func(man map[string]any) { man["wasm"].(map[string]any)["w97_surprise"] = 1 },
		"a misspelled field": func(man map[string]any) {
			man["config_mode"] = man["config_modes"]
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			bundle := w97FormatBundle(t, root, edit)
			w97RequireRefused(t, root, bundle, "manifest_unknown_field")
			want := "w97_surprise"
			if name == "a misspelled field" {
				want = "config_mode"
			}
			if _, _, err := update.LoadManifest(filepath.Join(bundle, "manifest.json")); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("the refusal must name the field %q: %v", want, err)
			}
		})
	}
}

// Guard (passes before the fix too): data after the manifest object is not a manifest.
func TestW97AManifestWithTrailingDataIsRefused(t *testing.T) {
	root := testRoot(t)
	bundle := w97FormatBundle(t, root, func(map[string]any) {})
	path := filepath.Join(bundle, "manifest.json")
	writeFile(t, path, readText(t, path)+"\n{}\n")
	if _, _, err := update.LoadManifest(path); err == nil {
		t.Fatal("a manifest followed by more JSON must be refused")
	}
}

// The builder writes the format into the signed manifest (on this tree's real build script).
func TestW97TheBuilderWritesTheManifestFormat(t *testing.T) {
	keys := genKeys(t, t.TempDir())
	export := t.TempDir()
	writeFile(t, filepath.Join(export, "amastan_sidecar_abc123.tar.zst"), "image-bytes-sidecar")
	raw, _ := json.Marshal(map[string]any{"bundle_format": 2, "images": []map[string]any{
		{"image": "amastan/sidecar:abc123", "bundle": "amastan_sidecar_abc123.tar.zst", "digest": "tag:abc123"},
	}})
	writeFile(t, filepath.Join(export, "manifest.json"), string(raw))
	bundle, out, err := runBundleBuilder(t, export, "--key", keys.key)
	if err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	body, err := os.ReadFile(filepath.Join(bundle, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man map[string]any
	if err := json.Unmarshal(body, &man); err != nil {
		t.Fatal(err)
	}
	if got, ok := man["manifest_format"].(float64); !ok || got != w97CurrentManifestFormat {
		t.Fatalf("the built manifest's manifest_format = %v, want %d", man["manifest_format"], w97CurrentManifestFormat)
	}
	if _, _, err := update.LoadManifest(filepath.Join(bundle, "manifest.json")); err != nil {
		t.Fatalf("the updater must read what the builder writes: %v", err)
	}
}
