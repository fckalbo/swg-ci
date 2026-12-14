package priv

import "os/exec"

// Command builds exec.Cmd with a fixed minimal environment.
func Command(path string, arg ...string) *exec.Cmd {
	cmd := exec.Command(path, arg...) //nolint:gosec // paths are fixed Ubuntu 24.04 constants
	cmd.Env = CleanExecEnv()
	return cmd
}
