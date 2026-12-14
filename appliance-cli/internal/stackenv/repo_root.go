package stackenv

import (
	"fmt"
	"os"
	"path/filepath"
)

// FindRepoRoot walks up from cwd until docker-compose.yml exists (go test runs from module dir).
func FindRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for n := 0; n < 8; n++ {
		if _, err := os.Stat(filepath.Join(dir, "docker-compose.yml")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("product repo root (docker-compose.yml) not found from cwd")
}
