package stackenv

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

var (
	reDockerHubMinio = regexp.MustCompile(`^minio/minio:`)
	reAmastanSHA     = regexp.MustCompile(`^amastan/[a-z0-9._-]+:[a-f0-9]{7,40}$`)
	reGoblinSHA      = regexp.MustCompile(`^goblin-(control|runner):[a-f0-9]{7,40}$`)
)

func communityImageExportable(image string) bool {
	image = strings.TrimSpace(image)
	if image == "" {
		return true
	}
	if strings.Contains(image, "@sha256:") {
		return true
	}
	if reAmastanSHA.MatchString(image) {
		return true
	}
	if reGoblinSHA.MatchString(image) {
		return true
	}
	return false
}

// assertCommunityRenderNoMinIO ensures R-IMG export never pulls unpullable Hub MinIO (Milvus-only).
func assertCommunityRenderNoMinIO(jsonBytes []byte) error {
	var doc struct {
		Services map[string]struct {
			Image string `json:"image"`
		} `json:"services"`
	}
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
		return err
	}
	if _, ok := doc.Services["minio"]; ok {
		return fmt.Errorf("minio service must not appear in Community render (Milvus/mod-ai-heavy only)")
	}
	for name, svc := range doc.Services {
		img := strings.TrimSpace(svc.Image)
		if img == "" {
			continue
		}
		if reDockerHubMinio.MatchString(img) {
			return fmt.Errorf("service %s uses unpullable Docker Hub MinIO image %q", name, img)
		}
	}
	return nil
}

func TestCommunityComposeExcludesMinIOBothSKUs(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	for _, wizardPack := range []string{"community-lite", "community-standard"} {
		t.Run(wizardPack, func(t *testing.T) {
			_, envFile := prepareCommunityComposeEnv(t, installRoot, wizardPack)
			cmd, err := CommunityComposeCmd(installRoot, wizardPack)
			if err != nil {
				t.Fatal(err)
			}
			j, err := ComposeConfigJSON(installRoot, cmd, envFile)
			if err != nil {
				t.Fatal(err)
			}
			if err := assertCommunityRenderNoMinIO(j); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// assertCommunityRenderImagesExportable applies R-IMG lib-image-pin-check rules when release pins are set.
func assertCommunityRenderImagesExportable(jsonBytes []byte) error {
	if err := assertCommunityRenderNoMinIO(jsonBytes); err != nil {
		return err
	}
	if os.Getenv("AMASTAN_COMMUNITY_VERIFY_IMAGE_PINS") != "1" {
		return nil
	}
	var doc struct {
		Services map[string]struct {
			Image string `json:"image"`
		} `json:"services"`
	}
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
		return err
	}
	var bad []string
	for name, svc := range doc.Services {
		img := strings.TrimSpace(svc.Image)
		if img == "" {
			continue
		}
		if !communityImageExportable(img) {
			bad = append(bad, fmt.Sprintf("%s=%s", name, img))
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("images not verify-image-digests exportable: %s", strings.Join(bad, ", "))
	}
	return nil
}
