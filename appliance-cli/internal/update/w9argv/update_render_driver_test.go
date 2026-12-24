package w9argv

import (
	"os"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// TestRebuildForTheUpdateRender is a driver, not a check. tests/scripts/test_w9_update_compose_set.py
// runs it to get the argv `update apply` stores on an updated tree before its restart (ruling W9-5
// Q17: the same builder, update.RebuildCommunityArgv, never a copy). It rewrites the runtime.env it is
// given. Without W9_UPDATE_RENDER_RUNTIME and W9_UPDATE_RENDER_ROOT it skips (the Python test fails
// when it does not see this test pass).
func TestRebuildForTheUpdateRender(t *testing.T) {
	rt, root := os.Getenv("W9_UPDATE_RENDER_RUNTIME"), os.Getenv("W9_UPDATE_RENDER_ROOT")
	if rt == "" || root == "" {
		t.Skip("driver for tests/scripts/test_w9_update_compose_set.py")
	}
	if _, err := update.RebuildCommunityArgv(rt, root); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
}
