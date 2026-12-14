//go:build !windows

package tray

import "fmt"

// Run starts the system tray agent (Windows only).
func Run() error {
	return fmt.Errorf("system tray requires Windows — build with: GOOS=windows GOARCH=amd64 go build -ldflags \"-H windowsgui\" -o pilot-tray.exe .")
}
