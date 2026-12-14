package network

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

func TestDirectEmptyGatewayDoesNotInventLab(t *testing.T) {
	plan, err := PlanProxyForCurrentUser("direct", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.SetProxyServer || strings.Contains(plan.ProxyServer, "192.168.122.79") {
		t.Fatalf("invented gateway: %+v", plan)
	}
	if err := ApplyProxyForCurrentUser("direct", "", "", ""); err != nil {
		t.Fatal(err)
	}
}

func TestApplyWinDirectEmptyHostErrors(t *testing.T) {
	if _, err := DirectGatewayAddr(domain.NetworkPolicy{ProxyMode: "direct"}); err == nil {
		t.Fatal("empty host must error")
	}
	if _, err := DirectGatewayAddr(domain.NetworkPolicy{GatewayHost: "192.0.2.10", HTTPPort: 0}); err == nil {
		t.Fatal("empty port must error")
	}
	got, err := DirectGatewayAddr(domain.NetworkPolicy{GatewayHost: "192.0.2.10", HTTPPort: 80})
	if err != nil || got != "192.0.2.10:80" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestPlanUnknownModeErrors(t *testing.T) {
	if _, err := PlanProxyForCurrentUser("weird", "", "", ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestPlanPacAndSystemHardRejected(t *testing.T) {
	for _, mode := range []string{"pac", "system", "PAC"} {
		if _, err := PlanProxyForCurrentUser(mode, `C:\ProgramData\AI-SWG\pilot\proxy.pac`, "192.0.2.10:80", ""); err == nil {
			t.Fatalf("expected hard-reject for mode=%s", mode)
		}
	}
}
