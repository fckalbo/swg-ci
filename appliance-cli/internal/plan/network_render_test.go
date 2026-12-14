package plan

import (
	"strings"
	"testing"
)

func mustRender(t *testing.T, d Desired) string {
	t.Helper()
	y, err := RenderNetplanYAML(d)
	if err != nil {
		t.Fatalf("RenderNetplanYAML: %v", err)
	}
	return y
}

func TestRenderNetplanNoGatewayWritesNoRoute(t *testing.T) {
	y := mustRender(t, Desired{MgmtNIC: "ens3", MgmtAddr: "192.0.2.11/24", DataAddr: "192.0.2.10/24"})
	if strings.Contains(y, "routes:") || strings.Contains(y, "via:") {
		t.Fatalf("no gateway entered, but a route was rendered (a route via the appliance itself):\n%s", y)
	}
	if !strings.Contains(y, "dhcp4: false") {
		t.Fatalf("static planes must switch the installer's DHCP off:\n%s", y)
	}
}

func TestRenderNetplanGatewayAndDNS(t *testing.T) {
	y := mustRender(t, Desired{
		MgmtNIC: "ens3", MgmtAddr: "192.0.2.11/24", DataAddr: "192.0.2.10/24",
		Gateway: "192.0.2.1", DNS: []string{"192.0.2.53", " ", "198.51.100.53"},
	})
	for _, want := range []string{
		"        - 192.0.2.11/24\n        - 192.0.2.10/24\n",
		"        - to: default\n          via: 192.0.2.1\n",
		"      nameservers:\n        addresses:\n          - 192.0.2.53\n          - 198.51.100.53\n",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("missing %q in:\n%s", want, y)
		}
	}
}

func TestRenderNetplanIsolatedPutsDataOnDataNIC(t *testing.T) {
	y := mustRender(t, Desired{
		NetMode: "isolated", MgmtNIC: "ens3", DataNIC: "ens4",
		MgmtAddr: "192.0.2.11/24", DataAddr: "198.51.100.10/24", Gateway: "192.0.2.1",
	})
	if !strings.Contains(y, "    ens4:\n      dhcp4: false\n      addresses:\n        - 198.51.100.10/24\n") {
		t.Fatalf("data address not on the data NIC:\n%s", y)
	}
	mgmtBlock := y[:strings.Index(y, "    ens4:")]
	if strings.Contains(mgmtBlock, "198.51.100.10") {
		t.Fatalf("data address also on the management NIC:\n%s", y)
	}
}

func TestFakeRunnerRefusesWhatPrivRefuses(t *testing.T) {
	f := &FakeRunner{}
	if err := f.Run("runtime-set", "NOT_A_KEY=1"); err == nil {
		t.Fatal("fake runner accepted a runtime key the real helper refuses")
	}
	if err := f.Run("runtime-set", "SWG_DATA_DISK=none"); err != nil {
		t.Fatalf("SWG_DATA_DISK=none must be accepted: %v", err)
	}
}
