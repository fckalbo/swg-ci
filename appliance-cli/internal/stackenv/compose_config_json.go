package stackenv

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ComposeConfigJSON runs docker compose config --format json and returns stdout.
func ComposeConfigJSON(installRoot, composeCmd, envFile string) ([]byte, error) {
	bin := DockerBinary()
	unstage, projectEnv, err := stageProjectDotenvForCompose(installRoot, envFile)
	if err != nil {
		return nil, err
	}
	defer unstage()
	argv, err := DockerComposeConfigArgv(composeCmd, projectEnv)
	if err != nil {
		return nil, err
	}
	// Replace trailing config -q with config --format json
	if len(argv) < 2 || argv[len(argv)-2] != "config" || argv[len(argv)-1] != "-q" {
		return nil, fmt.Errorf("unexpected compose argv tail")
	}
	argv = append(argv[:len(argv)-2], "config", "--format", "json")
	cmd := exec.Command(bin, argv...) //nolint:gosec
	cmd.Dir = installRoot
	cmd.Env = append(os.Environ(), "COMPOSE_IGNORE_ORPHANS=1")
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("compose config json: %w: %s", err, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

// ComposeJSONContains returns nil if every needle appears verbatim in rendered JSON.
func ComposeJSONContains(jsonBytes []byte, needles ...string) error {
	body := string(jsonBytes)
	for _, n := range needles {
		if n == "" {
			continue
		}
		if !strings.Contains(body, n) {
			return fmt.Errorf("compose json missing literal %q", n)
		}
	}
	var dummy map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &dummy); err != nil {
		return fmt.Errorf("compose json parse: %w", err)
	}
	return nil
}

// ComposeJSONServiceEnv checks an interpolated service environment value (post compose config).
func ComposeJSONServiceEnv(jsonBytes []byte, service, key, want string) error {
	var doc struct {
		Services map[string]struct {
			Environment json.RawMessage `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(jsonBytes, &doc); err != nil {
		return fmt.Errorf("compose json parse: %w", err)
	}
	svc, ok := doc.Services[service]
	if !ok {
		return fmt.Errorf("compose json: service %q missing", service)
	}
	if len(svc.Environment) == 0 {
		return fmt.Errorf("compose json: %q environment missing", service)
	}
	var asMap map[string]string
	if err := json.Unmarshal(svc.Environment, &asMap); err == nil {
		got := asMap[key]
		if composeEnvValueMatches(got, want) {
			return nil
		}
		return fmt.Errorf("compose json: %s.%s=%q want %q", service, key, got, want)
	}
	var asList []string
	if err := json.Unmarshal(svc.Environment, &asList); err != nil {
		return fmt.Errorf("compose json: %q environment shape", service)
	}
	prefix := key + "="
	for _, line := range asList {
		if strings.HasPrefix(line, prefix) {
			got := strings.TrimPrefix(line, prefix)
			if composeEnvValueMatches(got, want) {
				return nil
			}
			return fmt.Errorf("compose json: %s.%s=%q want %q", service, key, got, want)
		}
	}
	return fmt.Errorf("compose json: %s missing env %q", service, key)
}

// composeEnvValueMatches accepts compose-rendered $$ escapes for literal $ in values.
func composeEnvValueMatches(got, want string) bool {
	if got == want {
		return true
	}
	return got == strings.ReplaceAll(want, "$", "$$")
}
