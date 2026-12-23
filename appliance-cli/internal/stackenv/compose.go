package stackenv

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	communityComposeHelper = "scripts/release/lib-community-compose.sh"
	haComposePrintScript   = "scripts/appliance/deploy-appliance.sh"
)

// CommunityComposeCmd returns SWG_COMPOSE_CMD for the Community image (lite layout + pack).
func CommunityComposeCmd(installRoot, wizardPack string) (string, error) {
	return CommunityComposeCmdForScheme(installRoot, wizardPack, strings.TrimSpace(os.Getenv("ADMIN_UI_SCHEME")))
}

// HAComposeCmd returns the HA layout compose argv (deploy-appliance.sh --layout ha
// --print-compose): base lab stack plus amastan_modules_files(ha), no pack file.
// ADMIN_UI_SCHEME=http keeps the argv free of the HTTPS overlay for stable tests.
func HAComposeCmd(installRoot string) (string, error) {
	script := filepath.Join(installRoot, haComposePrintScript)
	if _, err := os.Stat(script); err != nil {
		return "", fmt.Errorf("HA compose helper missing at %s", script)
	}
	cmd := exec.Command("bash", haComposePrintScript, "--layout", "ha", "--print-compose") //nolint:gosec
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
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("HA compose argv: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	argv := strings.TrimSpace(stdout.String())
	if argv == "" {
		return "", fmt.Errorf("HA compose argv: empty stdout")
	}
	return ValidateComposeCmd(installRoot, argv)
}

// CommunityComposeCmdForScheme builds the compose argv for an explicit Admin UI
// scheme. Setup apply passes the same value it writes to .env and runtime.env,
// so the HTTPS overlay is in the argv exactly when the appliance says https.
// The module list comes from AMASTAN_COMMUNITY_MODULES in the process environment.
func CommunityComposeCmdForScheme(installRoot, wizardPack, scheme string) (string, error) {
	cmd, _, err := CommunityComposeAndModules(installRoot, wizardPack, scheme, os.Getenv("AMASTAN_COMMUNITY_MODULES"))
	return cmd, err
}

// CommunityComposeAndModules builds the compose argv and prints the resolved module list
// (core included) for modulesCSV. An empty modulesCSV means the pack's defaults. The ai-guard
// overlay is in the argv exactly when the resolved set holds mod-ai-guard, never because the
// operator named it; Lite never gets it.
func CommunityComposeAndModules(installRoot, wizardPack, scheme, modulesCSV string) (composeCmd, modulesEnabled string, err error) {
	return communityComposeAndModules(installRoot, wizardPack, scheme, modulesCSV, nil, os.Environ())
}

// CommunityComposeAndModulesForSSO is CommunityComposeAndModules for an explicit value of the
// SSO switch. Setup apply passes the value it is about to write (SWG_SSO_ENABLED in .env and
// runtime.env), so the argv it validates and stores has the sso profile exactly when this
// apply turns SSO on. Without it the helper reads the switch from the environment or from the
// .env already on disk: the previous apply's value, or none on a first install.
func CommunityComposeAndModulesForSSO(installRoot, wizardPack, scheme, modulesCSV, ssoEnabled string) (composeCmd, modulesEnabled string, err error) {
	return communityComposeAndModules(installRoot, wizardPack, scheme, modulesCSV, &ssoEnabled, os.Environ())
}

// CommunityComposeAndModulesStored is CommunityComposeAndModulesForSSO run with a scrubbed
// environment (W9-1 R4i item 5): PATH, the install root as the stack root, and the given stored
// inputs only. Nothing else of the caller's process environment (AMASTAN_MODULES_REGISTRY, a
// pack or module list, a scheme) can change the argv. The update uses it to rebuild the argv a
// box stored.
func CommunityComposeAndModulesStored(installRoot, wizardPack, scheme, modulesCSV, ssoEnabled string) (composeCmd, modulesEnabled string, err error) {
	base := []string{"PATH=" + os.Getenv("PATH"), "AMASTAN_STACK_ROOT=" + installRoot}
	return communityComposeAndModules(installRoot, wizardPack, scheme, modulesCSV, &ssoEnabled, base)
}

func communityComposeAndModules(installRoot, wizardPack, scheme, modulesCSV string, ssoEnabled *string, baseEnv []string) (composeCmd, modulesEnabled string, err error) {
	script := filepath.Join(installRoot, communityComposeHelper)
	if _, err := os.Stat(script); err != nil {
		return "", "", fmt.Errorf("community compose helper missing at %s (image must ship %s)", script, communityComposeHelper)
	}
	deployPack := DeployPackFromWizard(wizardPack)
	skuRel := SKUEnvRel(wizardPack)
	skuFile := filepath.Join(installRoot, skuRel)
	cmd := exec.Command("bash", "-c", "source scripts/release/lib-community-compose.sh && amastan_community_compose_argv && printf '\\n' && amastan_community_modules_enabled") //nolint:gosec
	cmd.Dir = installRoot
	scheme = strings.TrimSpace(scheme)
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("community compose argv: ADMIN_UI_SCHEME must be http or https (got %q)", scheme)
	}
	var env []string
	for _, e := range baseEnv {
		if strings.HasPrefix(e, "AMASTAN_COMMUNITY_MODULES=") {
			continue
		}
		if ssoEnabled != nil && strings.HasPrefix(e, SSOEnabledKey+"=") {
			continue
		}
		env = append(env, e)
	}
	if ssoEnabled != nil {
		env = append(env, SSOEnabledKey+"="+*ssoEnabled)
	}
	env = append(env,
		"AMASTAN_COMMUNITY_SKU_FILE="+skuFile,
		"AMASTAN_COMMUNITY_PACK="+deployPack,
		"ADMIN_UI_SCHEME="+scheme,
		"AMASTAN_ADMIN_UI_SCHEME_DEFAULT=http",
	)
	if mods := strings.TrimSpace(modulesCSV); mods != "" {
		env = append(env, "AMASTAN_COMMUNITY_MODULES="+mods)
	}
	cmd.Env = env
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", "", fmt.Errorf("community compose argv: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	raw := strings.TrimSpace(stdout.String())
	if raw == "" {
		return "", "", fmt.Errorf("community compose argv: empty stdout")
	}
	argv, mods, _ := strings.Cut(raw, "\n")
	argv = strings.TrimSpace(argv)
	mods = strings.TrimSpace(mods)
	if argv == "" || mods == "" {
		return "", "", fmt.Errorf("community compose argv: expected the argv and the module list")
	}
	valid, err := ValidateComposeCmd(installRoot, argv)
	if err != nil {
		return "", "", err
	}
	return valid, mods, nil
}

// ComposeProjectName extracts the docker compose -p project from SWG_COMPOSE_CMD.
func ComposeProjectName(composeCmd string) string {
	tokens := strings.Fields(strings.TrimSpace(composeCmd))
	for i := 0; i < len(tokens)-1; i++ {
		if tokens[i] == "-p" {
			return tokens[i+1]
		}
	}
	return ""
}

// ValidateComposeCmd checks SWG_COMPOSE_CMD shape and compose file presence.
func ValidateComposeCmd(installRoot, cmd string) (string, error) {
	tokens := strings.Fields(cmd)
	if len(tokens) < 3 || tokens[0] != "docker" || tokens[1] != "compose" {
		return "", fmt.Errorf("SWG_COMPOSE_CMD must start with \"docker compose\"")
	}
	for i := 2; i < len(tokens); i++ {
		switch tokens[i] {
		case "-p":
			if i+1 >= len(tokens) {
				return "", fmt.Errorf("SWG_COMPOSE_CMD: -p needs a value")
			}
			i++
		case "-f":
			if i+1 >= len(tokens) {
				return "", fmt.Errorf("SWG_COMPOSE_CMD: -f needs a file")
			}
			rel := tokens[i+1]
			if strings.Contains(rel, "..") {
				return "", fmt.Errorf("SWG_COMPOSE_CMD: bad -f path")
			}
			abs := filepath.Join(installRoot, rel)
			if _, err := os.Stat(abs); err != nil {
				return "", fmt.Errorf("SWG_COMPOSE_CMD: missing compose file %s", rel)
			}
			i++
		case "--profile":
			if i+1 >= len(tokens) {
				return "", fmt.Errorf("SWG_COMPOSE_CMD: --profile needs a value")
			}
			i++
		default:
			return "", fmt.Errorf("SWG_COMPOSE_CMD: unexpected token %q", tokens[i])
		}
	}
	return cmd, nil
}

// DockerComposeConfigArgv builds argv for: docker compose --env-file F … config -q
func DockerComposeConfigArgv(composeCmd, envFile string) ([]string, error) {
	tokens := strings.Fields(composeCmd)
	if len(tokens) < 2 || tokens[0] != "docker" || tokens[1] != "compose" {
		return nil, fmt.Errorf("invalid SWG_COMPOSE_CMD")
	}
	argv := []string{"compose", "--env-file", envFile}
	argv = append(argv, tokens[2:]...)
	argv = append(argv, "config", "-q")
	return argv, nil
}

// LoadSKUEnv merges public SKU tuning from the pack's config/sku/*.env file.
func LoadSKUEnv(installRoot, wizardPack string) (SecretVars, error) {
	path := filepath.Join(installRoot, SKUEnvRel(wizardPack))
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return SecretVars{
				"SWG_SKU":                     "community",
				"SWG_PACK":                    DeployPackFromWizard(wizardPack),
				"SWG_LAYOUT":                  "lite",
				"RBI_MAX_SESSIONS":            "10",
				"GOBLIN_LICENCE_MAX_SESSIONS": "10",
				"SWG_APPLIANCE_MODE":          "1",
			}, nil
		}
		return nil, err
	}
	defer f.Close()
	out := SecretVars{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = UnquoteDotenvValue(v)
	}
	if out["GOBLIN_LICENCE_MAX_SESSIONS"] == "" {
		out["GOBLIN_LICENCE_MAX_SESSIONS"] = "10"
	}
	return out, sc.Err()
}
