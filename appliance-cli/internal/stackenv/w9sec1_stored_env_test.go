package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W9-SEC1 round 2 (RULING (CTO) W9-SEC1 R1): the community compose helper reads its own tree's
// .env only (lib-community-compose.sh, round 1), so the stored-argv rebuild passes no
// AMASTAN_STACK_ROOT. The helper here reports what it was given, then fails, so the error
// carries it.
func TestStoredCommunityArgvPassesNoStackRoot(t *testing.T) {
	root := t.TempDir()
	helper := filepath.Join(root, communityComposeHelper)
	if err := os.MkdirAll(filepath.Dir(helper), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "amastan_community_compose_argv() { echo \"stack_root=${AMASTAN_STACK_ROOT-unset}\" >&2; return 1; }\n" +
		"amastan_community_modules_enabled() { :; }\n"
	if err := os.WriteFile(helper, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_STACK_ROOT", filepath.Join(root, "inherited"))
	_, _, err := CommunityComposeAndModulesStored(root, "community", "http", "", "0")
	if err == nil {
		t.Fatal("the test helper fails: an error was expected")
	}
	if !strings.Contains(err.Error(), "stack_root=unset") {
		t.Fatalf("the helper was given a stack root: %v", err)
	}
}
