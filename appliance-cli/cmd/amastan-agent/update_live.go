package main

// Host side of System › Updates (W4-U round 3). Verify and the apply gate run
// the read-only `amastan update verify|precheck` CLI; apply and rollback run the
// allowlisted amastan-priv verbs in one transient systemd unit, so a restart of
// this agent (or of the stack) never kills an update half-way, and a second
// start while one runs is refused by systemd (same unit name).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const (
	binAmastan     = "/usr/local/bin/amastan"
	binSystemdRun  = "/usr/bin/systemd-run"
	updateUnitName = "amastan-update"
)

func updateConfig(cfg *agent.Config) {
	cfg.UpdateRoot = update.Root()
	cfg.UpdateReserveBytes = update.DiskReserveBytes
	cfg.UpdateFreeBytes = freeBytes
	cfg.UpdateBusy = updateBusy
	cfg.UpdateIntentLock = update.IntentLockPath()
	cfg.UpdateVerify = func(p string) (map[string]any, error) { return runAmastanUpdateJSON("verify", p) }
	cfg.UpdatePrecheck = func(p string) error { _, err := runAmastanUpdateJSON("precheck", p); return err }
	// who is the agent route's fixed started_by (agent.UpdateStartedBy), checked again by priv.Parse.
	cfg.UpdateApply = func(p, who string) error {
		return startUpdateUnit(priv.VerbUpdateApply, p, priv.UpdateStartedByArg(who))
	}
	cfg.UpdateRollback = func(who string) error {
		return startUpdateUnit(priv.VerbUpdateRollback, priv.UpdateStartedByArg(who))
	}
	cfg.UpdateStatus = readUpdateStatus
}

func freeBytes(p string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(p, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// updateBusy: the update lock is held, an update holds the intent lock (it may still be
// before its update lock: verify and pre-checks), or the transient unit is still active.
// The intent lock that cannot be checked is an error (callers refuse).
func updateBusy() (bool, error) {
	if _, err := os.Lstat(update.LockPath()); err == nil {
		return true, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if held, err := safefs.LockHeld(update.IntentLockPath()); err != nil || held {
		return held, err
	}
	err := exec.Command(priv.BinSystemctl, "is-active", "--quiet", updateUnitName+".service").Run() //nolint:gosec // fixed args
	return err == nil, nil
}

// runAmastanUpdateJSON runs `amastan update <sub> <path> --json`; the last
// non-empty stderr line is the refusal reason.
func runAmastanUpdateJSON(sub, logical string) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binAmastan, "update", sub, filepath.Clean(logical), "--json") //nolint:gosec // fixed binary, validated path
	cmd.Env = priv.CleanExecEnv()
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, lastLineError(stderr.String(), err)
	}
	out := map[string]any{}
	if s := strings.TrimSpace(stdout.String()); s != "" {
		if err := json.Unmarshal([]byte(s), &out); err != nil {
			return nil, fmt.Errorf("update %s: unreadable result", sub)
		}
	}
	return out, nil
}

func startUpdateUnit(verb string, args ...string) error {
	argv := append([]string{
		"--unit=" + updateUnitName, "--collect", "--quiet",
		"--description=Amastan offline update (" + verb + ")",
		"--", plan.ResolvePrivBin(), verb,
	}, args...)
	if err := priv.Parse(verb, args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binSystemdRun, argv...) //nolint:gosec // fixed binary, allowlisted verb
	cmd.Env = priv.CleanExecEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return lastLineError(string(out), err)
	}
	return nil
}

func readUpdateStatus() (map[string]any, error) {
	st, err := update.ReadStatus()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	task, err := agent.ReadLatestUpdateTask(update.TasksDir())
	if err != nil {
		return nil, err
	}
	out["task"] = task
	return out, nil
}

func lastLineError(out string, err error) error {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if msg := strings.TrimSpace(lines[len(lines)-1]); msg != "" {
		return fmt.Errorf("%s", msg)
	}
	return err
}
