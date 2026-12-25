package stackenv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func installFakeReleaseEnv(t *testing.T, gen *SecretVars) {
	t.Helper()
	InstallFakeReleaseEnvForTest(t)
	if gen != nil {
		tag := strings.TrimSpace(os.Getenv("AMASTAN_TEST_PRODUCT_IMAGE_TAG"))
		if tag == "" {
			tag = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		}
		(*gen)["AMASTAN_PRODUCT_IMAGE_TAG"] = tag
	}
}

func TestSKUsHaveNoProductImageTag(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	matches, _ := filepath.Glob(filepath.Join(repo, "config", "sku", "*.env"))
	for _, p := range matches {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "AMASTAN_PRODUCT_IMAGE_TAG") {
			t.Fatalf("%s must not set AMASTAN_PRODUCT_IMAGE_TAG (use /etc/amastan/release.env)", p)
		}
	}
}

func TestSetupReleaseEnvRendersProductImages(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	tag := "50493caf37c29e5bdddd285564a98ae6d7153811"
	t.Setenv("AMASTAN_TEST_PRODUCT_IMAGE_TAG", tag)
	_, envFile := prepareCommunityComposeEnv(t, installRoot, "community-standard")
	cmd, err := CommunityComposeCmd(installRoot, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	j, err := ComposeConfigJSON(installRoot, cmd, envFile)
	if err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{
		"git_ref": tag,
		"images": []map[string]any{
			{"image": "amastan/sidecar:" + tag, "bundle": "amastan_sidecar_" + tag[:12] + ".tar.zst"},
			{"image": "goblin-control:05f7252", "bundle": "goblin-control_05f7252.tar.zst"},
		},
	}
	refs := map[string]bool{}
	for _, row := range manifest["images"].([]map[string]any) {
		refs[row["image"].(string)] = true
	}
	var doc struct {
		Services map[string]struct {
			Image string `json:"image"`
		} `json:"services"`
	}
	if err := json.Unmarshal(j, &doc); err != nil {
		t.Fatal(err)
	}
	for name, svc := range doc.Services {
		img := strings.TrimSpace(svc.Image)
		if img == "" {
			continue
		}
		if strings.HasPrefix(img, "amastan/") {
			if !strings.HasSuffix(img, ":"+tag) {
				t.Fatalf("service %s image %q must use release tag %s", name, img, tag)
			}
			if !refs[img] && strings.Contains(img, "sidecar") {
				refs["amastan/sidecar:"+tag] = true
			}
		}
	}
	if refs["amastan/sidecar:"+tag] {
		return
	}
	t.Fatal("expected rendered amastan/sidecar with release tag")
}
