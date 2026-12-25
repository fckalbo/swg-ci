package stackenv

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// W4-HW-a round 5/6/7: real `docker compose … config` for Setup's Lite, Community
// and HA argv. Host SWG_ML_DISABLED unset / empty / 1 →
// Lite always 1; Community ""/""/"1"; HA ""/""/"1".
// Without docker: skip, unless AMASTAN_REQUIRE_LIVE=1 (then fail closed).

// haComposeRequiredPlaceholder is the obvious non-secret value used for any
// ${VAR:?…} key that HA compose files require and Community secret prep omits
// (e.g. ADMIN_DEV_PASSWORD on docker-compose.lab-appliance.yml). Never a real secret.
const haComposeRequiredPlaceholder = "test-placeholder-not-a-secret"

// composeRequiredInterpKeys discovers every ${NAME:?…} interpolation key in the
// compose -f files of composeCmd (same discovery idea as scanning HA compose for
// required vars; secrets/*.env stubs stay with ensure-compose-secret-stubs.sh /
// WriteServiceSecrets).
func composeRequiredInterpKeys(installRoot, composeCmd string) ([]string, error) {
	re := regexp.MustCompile(`\$\{([A-Z0-9_]+):\?`)
	seen := map[string]struct{}{}
	var keys []string
	tokens := strings.Fields(composeCmd)
	for i := 0; i < len(tokens)-1; i++ {
		if tokens[i] != "-f" {
			continue
		}
		rel := tokens[i+1]
		body, err := os.ReadFile(filepath.Join(installRoot, rel))
		if err != nil {
			return nil, err
		}
		for _, m := range re.FindAllStringSubmatch(string(body), -1) {
			k := m[1]
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// ensureHAComposeRequiredEnv fills every ${X:?} key from the HA -f set that is
// still empty after Community prep, then rewrites envFile (names only matter for
// the report; values are the placeholder above or already-generated test secrets).
func ensureHAComposeRequiredEnv(t *testing.T, installRoot, composeCmd, envFile string, gen SecretVars) {
	t.Helper()
	keys, err := composeRequiredInterpKeys(installRoot, composeCmd)
	if err != nil {
		t.Fatal(err)
	}
	// Same file list as scripts/ci/ensure-compose-secret-stubs.sh: create missing
	// empty stubs only (never truncate). WriteServiceSecrets usually already did.
	ensureComposeSecretStubFiles(t, installRoot)
	changed := false
	for _, k := range keys {
		if strings.TrimSpace(gen[k]) != "" {
			continue
		}
		gen[k] = haComposeRequiredPlaceholder
		changed = true
	}
	if !changed {
		return
	}
	installStackDotenvForTest(t, installRoot, envFile, gen)
}

// ensureComposeSecretStubFiles mirrors scripts/ci/ensure-compose-secret-stubs.sh
// for a disposable install root (create missing empty files only).
func ensureComposeSecretStubFiles(t *testing.T, installRoot string) {
	t.Helper()
	dir := filepath.Join(installRoot, ServiceSecretsDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"cert-rotator.env", "sidecar.env", "mongodb.env", "keycloak.env", "keycloak-db.env",
		"dlp-engine.env", "dlp-worker.env", "saas-posture-worker.env", "mail-engine.env",
	} {
		p := filepath.Join(dir, name)
		if _, err := os.Lstat(p); err == nil {
			continue
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestComposeConfigSWGMLDisabledLiteCommunityAndHA(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	if !dockerComposeAvailable() {
		if os.Getenv("AMASTAN_REQUIRE_LIVE") == "1" {
			t.Fatal("AMASTAN_REQUIRE_LIVE=1 but docker compose is not available: cannot resolve effective SWG_ML_DISABLED")
		}
		t.Skip("docker compose not available")
	}

	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	install := LinkInstallRootForTest(t, repo)

	hosts := []struct {
		name string
		val  *string // nil = unset; non-nil = export (incl. "")
	}{
		{"unset", nil},
		{"empty", strPtr("")},
		{"one", strPtr("1")},
	}

	type layoutCase struct {
		name string
		want func(host *string) string
		prep func(t *testing.T) (composeCmd, envFile string)
	}
	layouts := []layoutCase{
		{
			name: "lite",
			want: func(*string) string { return "1" },
			prep: func(t *testing.T) (string, string) {
				t.Helper()
				_, envFile := prepareCommunityComposeEnv(t, install, "community-lite")
				cmd, err := CommunityComposeCmd(install, "community-lite")
				if err != nil {
					t.Fatal(err)
				}
				return cmd, envFile
			},
		},
		{
			name: "community",
			want: func(h *string) string {
				if h == nil || *h == "" {
					return ""
				}
				return *h
			},
			prep: func(t *testing.T) (string, string) {
				t.Helper()
				_, envFile := prepareCommunityComposeEnv(t, install, "community-standard")
				cmd, err := CommunityComposeCmd(install, "community-standard")
				if err != nil {
					t.Fatal(err)
				}
				return cmd, envFile
			},
		},
		{
			name: "ha",
			want: func(h *string) string {
				if h == nil || *h == "" {
					return ""
				}
				return *h
			},
			prep: func(t *testing.T) (string, string) {
				t.Helper()
				// Community secret/.env prep, then fill every ${X:?} the HA -f set
				// requires (lab-appliance ADMIN_DEV_PASSWORD etc.) with placeholders.
				gen, envFile := prepareCommunityComposeEnv(t, install, "community-standard")
				cmd, err := HAComposeCmd(install)
				if err != nil {
					t.Fatal(err)
				}
				ensureHAComposeRequiredEnv(t, install, cmd, envFile, gen)
				return cmd, envFile
			},
		},
	}

	for _, lay := range layouts {
		t.Run(lay.name, func(t *testing.T) {
			composeCmd, envFile := lay.prep(t)
			for _, h := range hosts {
				t.Run(h.name, func(t *testing.T) {
					want := lay.want(h.val)
					raw := runComposeConfigJSONML(t, install, composeCmd, envFile, h.val)
					assertEverySidecarMLDisabled(t, raw, want)
				})
			}
		})
	}
}

func strPtr(s string) *string { return &s }

func runComposeConfigJSONML(t *testing.T, installRoot, composeCmd, envFile string, mlDisabled *string) []byte {
	t.Helper()
	tokens := strings.Fields(composeCmd)
	if len(tokens) < 2 || tokens[0] != "docker" || tokens[1] != "compose" {
		t.Fatalf("bad compose cmd: %s", composeCmd)
	}
	argv := append([]string{"compose", "--env-file", envFile}, tokens[2:]...)
	argv = append(argv, "config", "--format", "json")
	cmd := exec.Command(DockerBinary(), argv...) //nolint:gosec
	cmd.Dir = installRoot
	var cleaned []string
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "SWG_ML_DISABLED=") {
			continue
		}
		cleaned = append(cleaned, e)
	}
	if mlDisabled != nil {
		cleaned = append(cleaned, "SWG_ML_DISABLED="+*mlDisabled)
	}
	cmd.Env = append(cleaned, "COMPOSE_IGNORE_ORPHANS=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return out
}

func assertEverySidecarMLDisabled(t *testing.T, configJSON []byte, want string) {
	t.Helper()
	var doc struct {
		Services map[string]struct {
			Environment json.RawMessage `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(configJSON, &doc); err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, svc := range doc.Services {
		if !isPlaneSidecarService(name) {
			continue
		}
		got, ok := composeEnvLookupJSON(svc.Environment, "SWG_ML_DISABLED")
		if !ok {
			continue
		}
		n++
		if got != want {
			t.Fatalf("%s SWG_ML_DISABLED=%q want %q", name, got, want)
		}
	}
	if n == 0 {
		t.Fatal("compose config has no plane sidecar with SWG_ML_DISABLED")
	}
}

func isPlaneSidecarService(name string) bool {
	switch name {
	case "sidecar", "sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d":
		return true
	default:
		return false
	}
}

func composeEnvLookupJSON(raw json.RawMessage, key string) (string, bool) {
	var asMap map[string]string
	if err := json.Unmarshal(raw, &asMap); err == nil {
		v, ok := asMap[key]
		return v, ok
	}
	var asList []string
	if err := json.Unmarshal(raw, &asList); err != nil {
		return "", false
	}
	prefix := key + "="
	for _, line := range asList {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix), true
		}
	}
	return "", false
}
