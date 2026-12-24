package agent

// Ruling W9-4 Q1 (CTO): GET /v1/net/mgmt-egress reads the file the host firewall writes
// (amastan-host-firewall.sh through amastan-egress-state-write; update.MgmtEgressStateLogical).
// Before the fix the agent read /run/amastan/mgmt-egress.json, which nothing writes: the answer was
// always "unknown", so the Directory row never said "the management egress is not ready".

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func TestMgmtEgressDefaultIsTheFileTheHostFirewallWrites(t *testing.T) {
	if DefaultMgmtEgressState != update.MgmtEgressStateLogical {
		t.Fatalf("the agent reads %q, the host firewall writes %q", DefaultMgmtEgressState, update.MgmtEgressStateLogical)
	}
}

// A closed management plane, as the host firewall writes it (egress_resolve, sort_keys), at the
// writer's path under a test root: the agent's default path, under the same root, answers not ready.
func TestAClosedStateFileWrittenByTheHostFirewallAnswersNotReady(t *testing.T) {
	root := t.TempDir()
	written := filepath.Join(root, update.MgmtEgressStateLogical)
	if err := os.MkdirAll(filepath.Dir(written), 0o755); err != nil {
		t.Fatal(err)
	}
	doc := `{"iface": null, "not_ready_since": 1766400000, "reason": "management_plane_closed", "src": null, "state": "not_ready", "subnet": "172.31.4.0/28"}` + "\n"
	if err := os.WriteFile(written, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	out := readMgmtEgressState(filepath.Join(root, DefaultMgmtEgressState))
	if out["ready"] != false || out["state"] != "not_ready" || out["reason"] != "the management network is closed" {
		t.Fatalf("closed management plane: %v", out)
	}
}
