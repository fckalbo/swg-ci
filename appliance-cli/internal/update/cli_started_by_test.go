package update_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// W4-U r3 follow-up 2: `amastan update rollback` tells amastan-priv it was started from the CLI, so
// the rollback task record says started_by "cli" (not "console").
func TestCLIRollbackNamesTheCLIAsStarter(t *testing.T) {
	testRoot(t)
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "argv")
	script := filepath.Join(dir, "fake-amastan-priv")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >"+argsFile+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_PRIV_BIN", script)
	var out, errOut strings.Builder
	if code := update.RunCLI([]string{"rollback"}, &out, &errOut); code != 0 {
		t.Fatalf("rollback: %d %s", code, errOut.String())
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(raw)); len(got) != 2 || got[0] != "update-rollback" || got[1] != "--started-by=cli" {
		t.Fatalf("amastan-priv argv %q, want [update-rollback --started-by=cli]", got)
	}
}
