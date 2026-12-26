//go:build linux

package linuxagent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 N1 (parity row 10): `amastan-agent firewall-restore` is what the boot unit
// amastan-agent-firewall.service runs, before the network is up. It loads the table the agent
// last loaded (hash checked first) and exits 0, or loads nothing and exits 1 naming why, so the
// unit shows failed. The service then carries the reason in the report's refused list until a
// heartbeat carrying it is accepted.

func restoreRig(t *testing.T) (*linuxpolicy.Host, *lt.Runner) {
	t.Helper()
	h, r := lt.New(t)
	old := firewallRestoreHost
	firewallRestoreHost = func() *linuxpolicy.Host { return h }
	t.Cleanup(func() { firewallRestoreHost = old })
	order := domain.DesiredState{
		Network:  domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.0.2.79", HTTPPort: 80, HTTPSPort: 443},
		Firewall: domain.FirewallPolicy{Enabled: true, ApprovedDNS: []string{"192.0.2.53"}},
	}
	if err := h.ApplyFirewall(context.Background(), order); err != nil {
		t.Fatal(err)
	}
	r.SetTable("") // the reboot
	return h, r
}

func TestFirewallRestoreCommandLoadsTheTableAndExitsZero(t *testing.T) {
	_, r := restoreRig(t)
	var out, errb bytes.Buffer
	if rc := Main([]string{"firewall-restore"}, nil, &out, &errb); rc != 0 {
		t.Fatalf("rc=%d stderr=%s", rc, errb.String())
	}
	if r.Table() == "" {
		t.Fatal("the table was not loaded at boot")
	}
	if !strings.Contains(out.String(), "restored") {
		t.Errorf("the journal must say the table was restored: %q", out.String())
	}
}

func TestFirewallRestoreCommandRefusesAChangedScriptAndExitsOne(t *testing.T) {
	h, r := restoreRig(t)
	if err := os.WriteFile(filepath.Join(h.StateDir, linuxpolicy.RestoreScriptFile), []byte("table inet amastan_agent {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if rc := Main([]string{"firewall-restore"}, nil, &out, &errb); rc != 1 {
		t.Fatalf("a refused restore must fail the unit: rc=%d", rc)
	}
	if r.Table() != "" {
		t.Fatal("a changed script was loaded")
	}
	if !strings.Contains(errb.String(), "firewall:restore_hash_mismatch") {
		t.Errorf("the journal must name the refusal: %q", errb.String())
	}
}

type hbPolicy struct {
	recPolicy
	hbErr error
}

func (p *hbPolicy) Heartbeat(_ context.Context, _ string, s domain.TelemetrySummary) error {
	p.hbs = append(p.hbs, s)
	return p.hbErr
}

func TestRefusedRestoreIsReportedUntilAHeartbeatCarryingItIsAccepted(t *testing.T) {
	h, _ := restoreRig(t)
	if err := os.Remove(filepath.Join(h.StateDir, linuxpolicy.RestoreScriptFile)); err != nil {
		t.Fatal(err)
	}
	if rc := Main([]string{"firewall-restore"}, nil, &bytes.Buffer{}, &bytes.Buffer{}); rc != 1 {
		t.Fatalf("rc=%d", rc)
	}
	rec := &hbPolicy{hbErr: errors.New("appliance unreachable")}
	g := withChannelStatus(getter{rec}, func() domain.DesiredState { return domain.DesiredState{} })
	ctx := context.Background()

	if err := g.Get().AckDesiredState(ctx, "tok", domain.TelemetrySummary{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rec.acks[0].Refused, ","), "firewall:restore_missing") {
		t.Fatalf("ack refused %v lacks firewall:restore_missing", rec.acks[0].Refused)
	}
	// A heartbeat the appliance did not accept: the reason stays for the next one.
	_ = g.Get().Heartbeat(ctx, "tok", domain.TelemetrySummary{})
	if !strings.Contains(strings.Join(rec.hbs[0].Refused, ","), "firewall:restore_missing") {
		t.Fatalf("heartbeat refused %v lacks firewall:restore_missing", rec.hbs[0].Refused)
	}
	if len(h.FirewallRestoreCodes()) != 1 {
		t.Fatal("a heartbeat that failed must not clear the restore failure")
	}
	// Accepted: cleared, and the next report no longer carries it.
	rec.hbErr = nil
	if err := g.Get().Heartbeat(ctx, "tok", domain.TelemetrySummary{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rec.hbs[1].Refused, ","), "firewall:restore_missing") {
		t.Fatalf("the accepted heartbeat must carry it: %v", rec.hbs[1].Refused)
	}
	_ = g.Get().Heartbeat(ctx, "tok", domain.TelemetrySummary{})
	if strings.Contains(strings.Join(rec.hbs[2].Refused, ","), "firewall:restore_") {
		t.Fatalf("after an accepted heartbeat the restore failure is cleared: %v", rec.hbs[2].Refused)
	}
}
