package priv

import (
	"context"
	"os/exec"
)

// CommandContext builds exec.Cmd with context and a fixed minimal environment.
func CommandContext(ctx context.Context, path string, arg ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, arg...) //nolint:gosec // paths are fixed constants
	cmd.Env = CleanExecEnv()
	return cmd
}
