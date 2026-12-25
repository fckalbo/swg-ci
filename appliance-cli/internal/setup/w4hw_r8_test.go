package setup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// W4-HW-a round 8: Compose 2.40.3 (appliance pin) rejects a -f file listed twice
// when list fields collide (e.g. security_opt). No Setup/deploy chain may
// include the same compose path more than once.

func TestComposeArgvNoDuplicateFiles(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	repo, err := stackenv.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := stackenv.LinkInstallRootForTest(t, repo)

	cases := []struct {
		name string
		cmd  func() (string, error)
	}{
		{
			name: "setup_lite",
			cmd: func() (string, error) {
				return stackenv.CommunityComposeCmd(install, "community-lite")
			},
		},
		{
			name: "setup_community",
			cmd: func() (string, error) {
				return stackenv.CommunityComposeCmd(install, "community-standard")
			},
		},
		{
			name: "setup_ha",
			cmd: func() (string, error) {
				return stackenv.HAComposeCmd(install)
			},
		},
		{
			name: "deploy_appliance_lite",
			cmd: func() (string, error) {
				return deployAppliancePrintCompose(install, "lite", "lite")
			},
		},
		{
			name: "deploy_appliance_ha",
			cmd: func() (string, error) {
				return deployAppliancePrintCompose(install, "ha", "")
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd, err := c.cmd()
			if err != nil {
				t.Fatal(err)
			}
			files := composeDashFFiles(t, cmd)
			if len(files) == 0 {
				t.Fatal("compose argv has no -f files")
			}
			seen := map[string]int{}
			var dupes []string
			for _, f := range files {
				seen[f]++
				if seen[f] == 2 {
					dupes = append(dupes, f)
				}
			}
			if len(dupes) > 0 {
				t.Fatalf("compose argv lists the same -f file more than once: %v (files %v)",
					dupes, files)
			}
		})
	}
}

// deployAppliancePrintCompose runs scripts/appliance/deploy-appliance.sh
// --print-compose for the given layout (and optional --pack).
func deployAppliancePrintCompose(installRoot, layout, pack string) (string, error) {
	script := filepath.Join(installRoot, "scripts/appliance/deploy-appliance.sh")
	args := []string{script, "--layout", layout, "--print-compose"}
	if pack != "" {
		args = []string{script, "--layout", layout, "--pack", pack, "--print-compose"}
	}
	cmd := exec.Command("bash", args...) //nolint:gosec
	cmd.Dir = installRoot
	var env []string
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "ADMIN_UI_SCHEME=") {
			continue
		}
		env = append(env, e)
	}
	env = append(env, "ADMIN_UI_SCHEME=http", "AMASTAN_ADMIN_UI_SCHEME_DEFAULT=http")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("deploy-appliance --print-compose: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// Progress lines may precede the argv; take the last "docker compose …" line.
	var argv string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "docker compose ") {
			argv = line
		}
	}
	if argv == "" {
		return "", fmt.Errorf("deploy-appliance --print-compose: no docker compose line in %q", strings.TrimSpace(string(out)))
	}
	return stackenv.ValidateComposeCmd(installRoot, argv)
}
