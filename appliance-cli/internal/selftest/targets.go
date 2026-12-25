package selftest

import (
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	labComposeProject       = "swg-project"
	communityComposeProject = "amastan-community"
	labInstallRoot          = "/home/swg/swg-project"
)

// DefaultInstallRoot is where compose and runtime env live for status/selftest when --root is omitted.
// AMASTAN_ROOT is honoured only under the disposable-VM marker (W9-SEC1 R4); the selftest units pass --root.
func DefaultInstallRoot() string {
	fixed := labInstallRoot
	if st, err := os.Stat(stackenv.DefaultProductInstallRoot); err == nil && st.IsDir() {
		fixed = stackenv.DefaultProductInstallRoot
	}
	return diskencrypt.ResolveTestPath("AMASTAN_ROOT", fixed, "amastan")
}

// DefaultSidecarContainer is the primary sidecar-a container for in-app selftest probes.
func DefaultSidecarContainer(installRoot string) string {
	project, sidecar := ResolveOperability(installRoot)
	_ = project
	return sidecar
}

// ResolveOperability returns compose project name and sidecar container from install layout / runtime.env.
func ResolveOperability(installRoot string) (project, sidecar string) {
	installRoot = strings.TrimSpace(installRoot)
	if installRoot == "" {
		installRoot = DefaultInstallRoot()
	}
	env, _ := LoadRuntimeEnv(RuntimeEnvPaths(installRoot))
	if cmd := strings.TrimSpace(env["SWG_COMPOSE_CMD"]); cmd != "" {
		if p := stackenv.ComposeProjectName(cmd); p != "" {
			return p, p + "-sidecar-a-1"
		}
	}
	sku := strings.TrimSpace(env["SWG_SKU"])
	switch sku {
	case "community", "community-lite", "community-standard", "sku-25":
		return communityComposeProject, communityComposeProject + "-sidecar-a-1"
	}
	if installRoot == stackenv.DefaultProductInstallRoot || installRoot == stackenv.InstallRoot() {
		return communityComposeProject, communityComposeProject + "-sidecar-a-1"
	}
	return labComposeProject, labComposeProject + "-sidecar-a-1"
}
