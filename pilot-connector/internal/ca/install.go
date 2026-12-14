package ca

import (
	"fmt"
	"os"
	"runtime"
)

// Install imports the pilot CA into the OS trust store for the current platform.
func Install(caPath string, system bool) error {
	switch runtime.GOOS {
	case "linux":
		return installLinux(caPath, system)
	case "darwin":
		return installDarwin(caPath, system)
	case "windows":
		return installWindows(caPath, system)
	default:
		return fmt.Errorf("install-ca unsupported on %s", runtime.GOOS)
	}
}

func copyFile(src, dst string) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, raw, 0o644)
}
