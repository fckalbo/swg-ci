package modules

// W9-SEC1 R5 (ledger W9-6 REBASE + Q5, P2): the ai_guard switch on a runtime.env without
// ADMIN_UI_SCHEME refuses and saves nothing (it never rebuilds the argv as http).

import (
	"bytes"
	"strings"
	"testing"
)

func TestSwitchWithoutTheSchemeRefusesAndSavesNothing(t *testing.T) {
	for _, on := range []bool{true, false} {
		mods := "core,dlp"
		if !on {
			mods = "core,dlp,ai_guard"
		}
		r := &fakeRunner{get: map[string]string{"SWG_COMPOSE_CMD": communityCmd, "AMASTAN_COMMUNITY_MODULES": mods}}
		var out bytes.Buffer
		err := Switch(repoRoot(t), r, "ai_guard", on, &out)
		if err == nil || !strings.Contains(err.Error(), "ADMIN_UI_SCHEME is not set in runtime.env; Setup writes it") {
			t.Fatalf("on=%v: err %v", on, err)
		}
		if len(r.sets) != 0 || r.restart != 0 || r.calls != 0 {
			t.Fatalf("on=%v: sets=%v restart=%d calls=%d", on, r.sets, r.restart, r.calls)
		}
	}
}
