//go:build !windows

package hiddenexec

import "os/exec"

// Command is a passthrough on non-Windows platforms.
func Command(name string, arg ...string) *exec.Cmd {
	return exec.Command(name, arg...)
}
