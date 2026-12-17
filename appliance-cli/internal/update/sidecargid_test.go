package update_test

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// The agent shares its socket and token with the same group the task records use.
func TestAgentAndTaskRecordsShareTheSidecarGroup(t *testing.T) {
	if agent.SidecarGID != update.SidecarGID {
		t.Fatalf("agent.SidecarGID %d != update.SidecarGID %d", agent.SidecarGID, update.SidecarGID)
	}
}
