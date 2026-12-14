package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposeProjectName(t *testing.T) {
	cmd := "docker compose -p amastan-community -f docker-compose.yml --profile appliance"
	if got := ComposeProjectName(cmd); got != "amastan-community" {
		t.Fatalf("got %q", got)
	}
	if ComposeProjectName("docker compose -f only.yml") != "" {
		t.Fatal("expected empty")
	}
}

func TestDockerComposeConfigArgvEnvFileBeforeSubcommand(t *testing.T) {
	cmd := "docker compose -p amastan-community -f docker-compose.yml --profile appliance"
	argv, err := DockerComposeConfigArgv(cmd, "/opt/amastan/.env")
	if err != nil {
		t.Fatal(err)
	}
	if argv[0] != "compose" || argv[1] != "--env-file" {
		t.Fatalf("argv head: %v", argv)
	}
	if !strings.HasSuffix(argv[len(argv)-2], "config") || argv[len(argv)-1] != "-q" {
		t.Fatalf("tail: %v", argv)
	}
}

func TestValidateComposeCmdRejectsPollutedArgv(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "docker-compose.yml"), []byte("services: {}\n"), 0o644)
	_, err := ValidateComposeCmd(root, "==> modules layout=lite")
	if err == nil {
		t.Fatal("expected reject")
	}
}

func TestFakeDockerComposeConfigArgvOrder(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "docker")
	script := `#!/bin/sh
if [ "$1" = "compose" ] && [ "$2" = "--env-file" ]; then
  for a in "$@"; do
    if [ "$a" = "config" ]; then exit 0; fi
  done
  echo "config subcommand missing or --env-file not before it" >&2
  exit 1
fi
echo "bad invocation: $*" >&2
exit 1
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_DOCKER_BIN", fake)
	root := testRoots(t)
	_ = os.MkdirAll(root, 0o755)
	rel := "docker-compose.yml"
	_ = os.WriteFile(filepath.Join(root, rel), []byte("services: {}\n"), 0o644)
	env := filepath.Join(root, ".env")
	_ = os.WriteFile(env, []byte("REDIS_PASSWORD='test'\n"), 0o600)
	cmd := "docker compose -f " + rel
	if err := ValidateComposeConfig(root, cmd, env); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateSecretsSetsApplianceMode(t *testing.T) {
	gen, err := GenerateSecrets(SecretVars{}, "192.0.2.10", "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	if gen["SWG_APPLIANCE_MODE"] != "1" {
		t.Fatalf("got %q", gen["SWG_APPLIANCE_MODE"])
	}
}
