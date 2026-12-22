package main

// W9-2 §4.6 (built images): amastan-priv metrics-push start|reload|stop, run by amastan-agent after it
// has written /var/lib/amastan/metrics-push. Uses the stored compose argv (SWG_COMPOSE_CMD in
// runtime.env) and keeps SWG_METRICS_PUSH_ENABLED in the stack .env, which lib-community-compose.sh
// reads to add --profile metrics-push on the next start.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	binDocker              = "/usr/bin/docker"
	metricsPushService     = "metrics-push"
	metricsPushEnabledKey  = "SWG_METRICS_PUSH_ENABLED"
	metricsPushStepTimeout = 5 * time.Minute
)

// testMetricsPush replaces docker under a test live root: (argv) -> error.
var testMetricsPush func(argv []string) error

func liveMetricsPush(action string) error {
	vars, err := stackenv.ParseDotenv(priv.RuntimeEnvPath())
	if err != nil {
		return fmt.Errorf("runtime.env unreadable: %w", err)
	}
	root := stackenv.InstallRoot()
	composeCmd, err := stackenv.ValidateComposeCmd(root, strings.TrimSpace(vars["SWG_COMPOSE_CMD"]))
	if err != nil {
		return err
	}
	base := append(strings.Fields(composeCmd)[1:], "--profile", metricsPushService)
	var steps [][]string
	switch action {
	case "start":
		steps = [][]string{append(append([]string{}, base...), "up", "-d", "--no-deps", metricsPushService)}
	case "reload":
		steps = [][]string{append(append([]string{}, base...), "kill", "-s", "HUP", metricsPushService)}
	case "stop":
		steps = [][]string{
			append(append([]string{}, base...), "stop", metricsPushService),
			append(append([]string{}, base...), "rm", "-f", metricsPushService),
		}
	default:
		return fmt.Errorf("metrics-push needs start, reload or stop")
	}
	if action != "reload" {
		flag := map[string]string{"start": "1", "stop": "0"}[action]
		if err := stackenv.SetDotenvKey(stackenv.DotEnvPath(), metricsPushEnabledKey, flag); err != nil {
			return fmt.Errorf("save %s: %w", metricsPushEnabledKey, err)
		}
	}
	for _, argv := range steps {
		if priv.LiveRoot() != "/" {
			if testMetricsPush != nil {
				if err := testMetricsPush(argv); err != nil {
					return err
				}
			}
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), metricsPushStepTimeout)
		cmd := priv.CommandContext(ctx, binDocker, argv...)
		cmd.Dir = root
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return fmt.Errorf("docker %s %s: %w: %s", argv[len(argv)-2], metricsPushService, err, pickStackError(string(out)))
		}
	}
	return nil
}
