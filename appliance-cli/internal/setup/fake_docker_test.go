package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// installFakeDocker records argv and succeeds for compose config.
func installFakeDocker(t *testing.T, dir string) string {
	t.Helper()
	binDir := filepath.Join(dir, "fakebin")
	_ = os.MkdirAll(binDir, 0o755)
	log := filepath.Join(dir, "docker-calls.log")
	fake := filepath.Join(binDir, "docker")
	script := fmt.Sprintf(`#!/bin/sh
echo "$@" >>%q
if [ "$1" = "compose" ]; then
  for a in "$@"; do
    if [ "$a" = "config" ]; then exit 0; fi
  done
fi
exit 0
`, log)
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_DOCKER_BIN", fake)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}
