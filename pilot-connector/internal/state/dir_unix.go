//go:build !windows

package state

import (
	"os"
	"path/filepath"
)

func defaultStateDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".config/ai-swg-pilot"
	}
	return filepath.Join(home, ".config", "ai-swg-pilot")
}
