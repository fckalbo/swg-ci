package stackenv

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// DockerFixedPath is the docker program the image's docker-ce package installs.
const DockerFixedPath = "/usr/bin/docker"

// DockerBinary returns the docker executable: AMASTAN_DOCKER_BIN only under the disposable-VM marker
// (W9-SEC1 R4: the console does not scrub its environment), otherwise DockerFixedPath.
func DockerBinary() string {
	return diskencrypt.ResolveTestPath("AMASTAN_DOCKER_BIN", DockerFixedPath, "amastan")
}

// ValidateComposeConfig runs docker compose config -q with the given env file and argv.
func ValidateComposeConfig(installRoot, composeCmd, envFile string) error {
	bin := DockerBinary()
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("docker not installed — skip compose validate on this host")
	}
	if bin == DockerFixedPath {
		if err := exec.Command(bin, "compose", "version").Run(); err != nil {
			return fmt.Errorf("docker compose not available — skip compose validate on this host")
		}
	}
	unstage, projectEnv, err := stageProjectDotenvForCompose(installRoot, envFile)
	if err != nil {
		return err
	}
	defer unstage()
	argv, err := DockerComposeConfigArgv(composeCmd, projectEnv)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, argv...) //nolint:gosec // argv from validated compose cmd
	cmd.Dir = installRoot
	cmd.Env = append(os.Environ(),
		"COMPOSE_IGNORE_ORPHANS=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("compose config: %w: %s", err, bytesTrim(out))
	}
	return nil
}

func bytesTrim(b []byte) string {
	return strings.TrimSpace(string(b))
}
