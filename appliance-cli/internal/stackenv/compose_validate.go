package stackenv

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// DockerBinary returns the docker executable (override with AMASTAN_DOCKER_BIN in tests).
func DockerBinary() string {
	if p := strings.TrimSpace(os.Getenv("AMASTAN_DOCKER_BIN")); p != "" {
		return p
	}
	return "docker"
}

// ValidateComposeConfig runs docker compose config -q with the given env file and argv.
func ValidateComposeConfig(installRoot, composeCmd, envFile string) error {
	bin := DockerBinary()
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("docker not installed — skip compose validate on this host")
	}
	if os.Getenv("AMASTAN_DOCKER_BIN") == "" {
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
