package stackenv

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommunityComposeArgvProductOnly(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	if os.Getenv("AMASTAN_DOCKER_BIN") != "" {
		return
	}
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := LinkInstallRootForTest(t, repo)
	cmd, err := CommunityComposeCmd(install, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{
		"lab-appliance",
		"compose/archive/docker-compose.email.yml",
	}
	for _, bad := range forbidden {
		if strings.Contains(cmd, bad) {
			t.Fatalf("community argv must not reference %q: %s", bad, cmd)
		}
	}
	if n := strings.Count(cmd, "compose/archive/"); n != 1 || !strings.Contains(cmd, "compose/archive/docker-compose.ha-data.yml") {
		t.Fatalf("community argv may only use ha-data archive overlay, got: %s", cmd)
	}
	allow, err := loadG2SourceAllowlist(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range composeFilesFromCmd(cmd) {
		if !pathAllowedByG2Allowlist(rel, allow) {
			t.Fatalf("community -f %q is not covered by packaging/image/amastan-source-paths.txt", rel)
		}
	}
	// Overlays added at runtime by scripts/appliance/lib-runtime-env.sh
	// (amastan_compose_for_admin_ui_scheme adds the HTTPS overlay when ADMIN_UI_SCHEME=https).
	for _, rel := range []string{"compose/admin-ui-https.yml"} {
		if !pathAllowedByG2Allowlist(rel, allow) {
			t.Fatalf("runtime overlay %q is not covered by packaging/image/amastan-source-paths.txt", rel)
		}
	}
}

func composeFilesFromCmd(cmd string) []string {
	tokens := strings.Fields(cmd)
	var files []string
	for i := 0; i < len(tokens); i++ {
		if tokens[i] == "-f" && i+1 < len(tokens) {
			files = append(files, tokens[i+1])
			i++
		}
	}
	return files
}

func loadG2SourceAllowlist(repo string) ([]string, error) {
	path := filepath.Join(repo, "packaging/image/amastan-source-paths.txt")
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.TrimSuffix(line, "/"))
	}
	return out, sc.Err()
}

func pathAllowedByG2Allowlist(rel string, allow []string) bool {
	rel = filepath.ToSlash(rel)
	for _, prefix := range allow {
		prefix = strings.TrimSuffix(prefix, "/")
		if rel == prefix {
			return true
		}
		if strings.HasSuffix(prefix, "/") || strings.Contains(prefix, "/") {
			if strings.HasPrefix(rel, prefix+"/") {
				return true
			}
		}
		switch {
		case strings.HasSuffix(prefix, ".yml"), strings.HasSuffix(prefix, ".yaml"),
			strings.HasSuffix(prefix, ".sh"), strings.HasSuffix(prefix, ".py"),
			strings.HasSuffix(prefix, ".txt"), strings.HasSuffix(prefix, ".md"),
			strings.HasSuffix(prefix, ".wasm"), strings.HasSuffix(prefix, ".example"),
			strings.HasSuffix(prefix, ".cfg"), strings.HasSuffix(prefix, ".pem"),
			strings.HasSuffix(prefix, ".pac"), strings.HasSuffix(prefix, ".env"):
			// exact file entry
		default:
			if strings.HasPrefix(rel, prefix+"/") {
				return true
			}
		}
	}
	// Directory prefixes in allowlist (trailing / omitted in file).
	for _, prefix := range allow {
		if strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	return false
}
