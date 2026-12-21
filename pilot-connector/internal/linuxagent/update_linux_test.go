//go:build linux

package linuxagent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/app"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/software"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L6 (parity rows 14 and 17): the Linux service installs catalogue items as .deb packages
// and updates itself; the ack carries each item's own result and the self-update's, never a
// blanket software:unsupported_os.

func TestTheServiceUsesTheDebEnforcer(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "amastan-agent")
	t.Setenv("PILOT_STATE_DIR", dir)
	identity.ClearProtectorsForTest()
	if err := identity.NewStore().Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	a, err := app.New(config.Load())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { channelExtraCodes = nil })
	deb := wireSoftware(a)
	if deb == nil {
		t.Fatal("no .deb enforcer")
	}
	if got, ok := a.Reconciler.Software.(*software.DebEnforcer); !ok || got != deb {
		t.Fatalf("the reconciler still uses %T: catalogue items would go to msiexec", a.Reconciler.Software)
	}
	if deb.OnProgress == nil {
		t.Fatal("install progress is not reported to the session helper")
	}
	if channelExtraCodes == nil {
		t.Fatal("the self-update's codes do not reach the ack")
	}
}

func TestAckCarriesTheSelfUpdateCodes(t *testing.T) {
	rec := &recPolicy{}
	old := channelExtraCodes
	t.Cleanup(func() { channelExtraCodes = old })
	channelExtraCodes = func() []string { return []string{"software:amastan-agent:update_failed"} }
	g := withChannelStatus(getter{rec}, func() domain.DesiredState { return domain.DesiredState{} })
	if err := g.Get().AckDesiredState(context.Background(), "tok", domain.TelemetrySummary{}); err != nil {
		t.Fatal(err)
	}
	if err := g.Get().Heartbeat(context.Background(), "tok", domain.TelemetrySummary{}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []domain.TelemetrySummary{rec.acks[0], rec.hbs[0]} {
		if strings.Join(s.Refused, ",") != "software:amastan-agent:update_failed" {
			t.Fatalf("refused %v", s.Refused)
		}
	}
}

func TestStatusSaysHowTheLastAgentUpdateWent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "amastan-agent")
	t.Setenv("PILOT_STATE_DIR", dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(software.UpdateRecord{From: "1.1.0", To: "1.2.0", Phase: "failed", Detail: "update to 1.2.0 failed: 1.1.0 is still running"})
	if err := os.WriteFile(filepath.Join(state.Dir(), software.UpdateRecordFile), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	old := socketPath
	socketPath = filepath.Join(t.TempDir(), "none.sock")
	t.Cleanup(func() { socketPath = old })
	code, out := run(t, "", "status")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "agent update: failed (1.1.0 -> 1.2.0): update to 1.2.0 failed: 1.1.0 is still running") {
		t.Fatalf("status:\n%s", out)
	}
}
