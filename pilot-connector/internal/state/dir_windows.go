//go:build windows

package state

import (
	"os"
	"path/filepath"
)

// defaultStateDir is the machine-wide service/tray store. Interactive
// Administrateur must read the same files as Session-0 SWGAgent — never
// %USERPROFILE%\.config\ai-swg-pilot.
func defaultStateDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "AI-SWG", "pilot")
	}
	return `C:\ProgramData\AI-SWG\pilot`
}
