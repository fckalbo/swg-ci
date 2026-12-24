package main

// W9-6 §5.2 (built images): amastan-priv own-monitoring on|off, run by amastan-agent for
// PUT /v1/monitoring/own. The module resolver (scripts/appliance/resolve_modules.py, shipped on the
// image) decides from runtime.env (SWG_LAYOUT, SWG_MODULES_ENABLED) and the switch what to stop (on)
// or start (off); the caller never names a service. Prometheus and Alertmanager are never touched
// (founder D9). SWG_OWN_MONITORING is saved in the stack .env after the services changed, so a
// failure leaves the saved switch as it was. Resolver exit 3 is ruling Q3 (the operator's module
// list names obs_full): refused with priv.OwnMonitoringRefused, nothing run, nothing saved.
// Stdout: one JSON line {"state","stopped","started"} for amastan-agent.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	binPython3               = "/usr/bin/python3"
	ownMonitoringKey         = "SWG_OWN_MONITORING"
	ownMonitoringModule      = "obs_full"
	ownMonitoringResolver    = "scripts/appliance/resolve_modules.py"
	ownMonitoringConflictRC  = 3
	ownMonitoringStepTimeout = 100 * time.Second // amastan-agent waits 110 s; the sidecar 120 s
)

var (
	ownMonitoringNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	ownMonitoringModulesRe = regexp.MustCompile(`^[a-z0-9_,-]*$`)
	ownMonitoringNever     = map[string]bool{"prometheus_ha": true, "alertmanager": true}
)

// testOwnMonitoring replaces python3 and docker under a test live root: (bin, argv, env) -> stdout,
// stderr, exit code.
var testOwnMonitoring func(bin string, argv, env []string) ([]byte, []byte, int)

type ownMonitoringPlan struct {
	Enabled map[string]bool `json:"enabled"`
	Meta    map[string]struct {
		ComposeProfile string   `json:"compose_profile"`
		Services       []string `json:"services"`
	} `json:"meta"`
	Own *struct {
		On    bool     `json:"on"`
		Stops []string `json:"stops"`
	} `json:"own_monitoring"`
}

// ownMonitoringExec runs bin argv with env in the install root: (stdout, stderr, exit code, error
// when it could not run at all).
func ownMonitoringExec(root, bin string, argv, env []string) ([]byte, []byte, int, error) {
	if priv.LiveRoot() != "/" {
		if testOwnMonitoring == nil {
			return nil, nil, -1, errors.New("own-monitoring: no test runner under a test live root")
		}
		out, errOut, code := testOwnMonitoring(bin, argv, env)
		return out, errOut, code, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), ownMonitoringStepTimeout)
	defer cancel()
	cmd := priv.CommandContext(ctx, bin, argv...)
	cmd.Env = env
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return stdout.Bytes(), stderr.Bytes(), exit.ExitCode(), nil
	}
	if err != nil {
		return nil, nil, -1, err
	}
	return stdout.Bytes(), stderr.Bytes(), 0, nil
}

func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func liveOwnMonitoring(action string, out io.Writer) error {
	want := map[string]string{"on": "1", "off": "0"}[action]
	if want == "" {
		return fmt.Errorf("own-monitoring needs on or off")
	}
	vars, err := stackenv.ParseDotenv(priv.RuntimeEnvPath())
	if err != nil {
		return fmt.Errorf("runtime.env unreadable: %w", err)
	}
	root := stackenv.InstallRoot()
	composeCmd, err := stackenv.ValidateComposeCmd(root, strings.TrimSpace(vars["SWG_COMPOSE_CMD"]))
	if err != nil {
		return err
	}
	layout := strings.TrimSpace(vars["SWG_LAYOUT"])
	switch layout {
	case "lite", "standard", "ha":
	default:
		return fmt.Errorf("runtime.env has no SWG_LAYOUT (lite|standard|ha)")
	}
	modules := strings.TrimSpace(vars["SWG_MODULES_ENABLED"])
	if !ownMonitoringModulesRe.MatchString(modules) {
		return fmt.Errorf("runtime.env SWG_MODULES_ENABLED is not a module list")
	}
	dotenv := stackenv.DotEnvPath()
	if _, err := os.Stat(dotenv); err != nil {
		return fmt.Errorf("stack .env missing; the switch would not survive the next start")
	}

	argv := []string{"-I", filepath.Join(root, ownMonitoringResolver), "--layout", layout, "--modules", modules,
		"--stack-env", dotenv, "--format", "json"}
	env := append(priv.CleanExecEnv(), ownMonitoringKey+"="+want)
	stdout, stderr, code, err := ownMonitoringExec(root, binPython3, argv, env)
	if err != nil {
		return fmt.Errorf("module resolver did not run: %w", err)
	}
	if code == ownMonitoringConflictRC {
		return fmt.Errorf("%s %s", priv.OwnMonitoringRefused, lastLine(stderr))
	}
	if code != 0 {
		return fmt.Errorf("module resolver failed (exit %d): %s", code, lastLine(stderr))
	}
	var plan ownMonitoringPlan
	if err := json.Unmarshal(stdout, &plan); err != nil {
		return fmt.Errorf("module resolver: unexpected output")
	}
	if plan.Own == nil {
		return fmt.Errorf("module resolver does not know the switch (resolve_modules.py older than this amastan-priv)")
	}
	if plan.Own.On != (want == "1") {
		return fmt.Errorf("module resolver did not read the switch")
	}
	meta := plan.Meta[ownMonitoringModule]
	var names []string
	if want == "1" {
		names = append(names, plan.Own.Stops...)
	} else if plan.Enabled[ownMonitoringModule] {
		names = append(names, meta.Services...)
	}
	sort.Strings(names)
	for _, n := range names {
		if ownMonitoringNever[n] {
			return fmt.Errorf("refusing to stop or start %s", n)
		}
		if !ownMonitoringNameRe.MatchString(n) {
			return fmt.Errorf("module resolver: unexpected service name")
		}
	}
	if len(names) > 0 && !ownMonitoringNameRe.MatchString(meta.ComposeProfile) {
		return fmt.Errorf("module resolver: unexpected compose profile")
	}

	base := append(strings.Fields(composeCmd)[1:], "--profile", meta.ComposeProfile)
	var steps [][]string
	if len(names) > 0 {
		if want == "1" {
			steps = [][]string{
				append(append(append([]string{}, base...), "stop"), names...),
				append(append(append([]string{}, base...), "rm", "-f"), names...),
			}
		} else {
			steps = [][]string{append(append(append([]string{}, base...), "up", "-d", "--no-deps"), names...)}
		}
	}
	for _, step := range steps {
		_, errOut, code, err := ownMonitoringExec(root, binDocker, step, priv.CleanExecEnv())
		if err != nil || code != 0 {
			verb := step[len(base)]
			return fmt.Errorf("docker compose %s failed (exit %d): %s; the saved switch is unchanged", verb, code, pickStackError(string(errOut)))
		}
	}
	if err := stackenv.SetDotenvKey(dotenv, ownMonitoringKey, want); err != nil {
		return fmt.Errorf("save %s: %w", ownMonitoringKey, err)
	}
	reply := map[string]any{"state": action, "stopped": []string{}, "started": []string{}}
	if len(names) > 0 {
		if want == "1" {
			reply["stopped"] = names
		} else {
			reply["started"] = names
		}
	}
	return json.NewEncoder(out).Encode(reply)
}
