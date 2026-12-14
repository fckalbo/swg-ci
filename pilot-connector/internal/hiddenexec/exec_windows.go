//go:build windows

package hiddenexec

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// Command returns an exec.Cmd that never shows a console window.
func Command(name string, arg ...string) *exec.Cmd {
	cmd := exec.Command(name, arg...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	return cmd
}
