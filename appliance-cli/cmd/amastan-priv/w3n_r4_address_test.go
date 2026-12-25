package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func writeAppliedNetplan(t *testing.T, root, body string) {
	t.Helper()
	dir := filepath.Join(root, "etc", "netplan")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "99-amastan.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func linkedNetplanYAML(nic, mgmtCIDR, dataCIDR, gateway string) string {
	y, err := plan.RenderNetplanYAML(plan.Desired{
		NetMode:  "linked",
		MgmtNIC:  nic,
		DataNIC:  nic,
		MgmtAddr: mgmtCIDR,
		DataAddr: dataCIDR,
		Gateway:  gateway,
		DNS:      []string{"192.0.2.53"},
	})
	if err != nil {
		panic(err)
	}
	return y
}

func isolatedNetplanYAML(mgmtNIC, dataNIC, mgmtCIDR, dataCIDR, gateway string) string {
	y, err := plan.RenderNetplanYAML(plan.Desired{
		NetMode:  "isolated",
		MgmtNIC:  mgmtNIC,
		DataNIC:  dataNIC,
		MgmtAddr: mgmtCIDR,
		DataAddr: dataCIDR,
		Gateway:  gateway,
		DNS:      []string{"192.0.2.53"},
	})
	if err != nil {
		panic(err)
	}
	return y
}

// W3-N-r4: when Setup's applied netplan (and desired staging) cannot be read, refuse.
func TestChangeAddressRefusesWhenAppliedNetplanMissing(t *testing.T) {
	restoreEnvAfterRun(t)
	root := changeAddressFixture(t)
	// Runtime holds addresses only — nothing writes SWG_*_NIC in production.
	seedPlaneRuntime(t, root, "192.0.2.10", "198.51.100.10", "", "")
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })

	if code := run([]string{"change-mgmt-address", "192.0.2.20/24"}); code == 0 {
		t.Fatal("change-mgmt-address must refuse when applied netplan NICs/mode cannot be read")
	}
	if code := run([]string{"change-data-address", "198.51.100.20/24"}); code == 0 {
		t.Fatal("change-data-address must refuse when applied netplan NICs/mode cannot be read")
	}
}

// W3-N-r4: linked stays linked; only the changed plane's address moves; NIC preserved.
func TestChangeAddressKeepsLinkedModeAndNIC(t *testing.T) {
	restoreEnvAfterRun(t)
	root := changeAddressFixture(t)
	seedPlaneRuntime(t, root, "192.0.2.10", "198.51.100.10", "", "")
	writeAppliedNetplan(t, root, linkedNetplanYAML("enp1s0", "192.0.2.10/24", "198.51.100.10/24", "192.0.2.1"))
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })

	if code := run([]string{"change-mgmt-address", "192.0.2.20/24"}); code != 0 {
		t.Fatalf("change-mgmt-address exit %d", code)
	}
	body, err := os.ReadFile(filepath.Join(root, "etc", "netplan", "99-amastan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "enp1s0:") {
		t.Fatalf("linked change must keep the applied NIC enp1s0:\n%s", text)
	}
	if strings.Contains(text, "enp8s0:") || strings.Count(text, ":\n") < 1 {
		t.Fatalf("linked must stay a single plane NIC:\n%s", text)
	}
	// Two addresses still on the one NIC (mgmt updated, data untouched).
	if !strings.Contains(text, "192.0.2.20/24") || !strings.Contains(text, "198.51.100.10/24") {
		t.Fatalf("want updated mgmt + unchanged data on linked NIC:\n%s", text)
	}
	if strings.Contains(text, "ens3") {
		t.Fatalf("must not rewrite onto hardcoded ens3:\n%s", text)
	}
}

// W3-N-r4: isolated stays isolated with both NICs; other plane untouched.
func TestChangeAddressKeepsIsolatedBothNICs(t *testing.T) {
	restoreEnvAfterRun(t)
	root := changeAddressFixture(t)
	seedPlaneRuntime(t, root, "192.0.2.10", "198.51.100.10", "", "")
	writeAppliedNetplan(t, root, isolatedNetplanYAML("enp1s0", "enp8s0", "192.0.2.10/24", "198.51.100.10/24", "192.0.2.1"))
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })

	if code := run([]string{"change-data-address", "198.51.100.20/24"}); code != 0 {
		t.Fatalf("change-data-address exit %d", code)
	}
	body, err := os.ReadFile(filepath.Join(root, "etc", "netplan", "99-amastan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "enp1s0:") || !strings.Contains(text, "enp8s0:") {
		t.Fatalf("isolated must keep both NICs:\n%s", text)
	}
	mgmtBlock := text[:strings.Index(text, "enp8s0:")]
	if !strings.Contains(mgmtBlock, "192.0.2.10/24") {
		t.Fatalf("management NIC/address must be untouched:\n%s", text)
	}
	if strings.Contains(mgmtBlock, "198.51.100.") {
		t.Fatalf("data address must not land on management NIC:\n%s", text)
	}
	dataBlock := text[strings.Index(text, "enp8s0:"):]
	if !strings.Contains(dataBlock, "198.51.100.20/24") {
		t.Fatalf("data address must update on data NIC:\n%s", text)
	}
	if strings.Contains(text, "ens3") {
		t.Fatalf("must not rewrite onto hardcoded ens3:\n%s", text)
	}
}

// W3-N-r4: wrong-NIC refusal uses NICs from applied netplan (no SWG_*_NIC in env).
func TestChangeAddressRefusesIsolatedWrongNICFromAppliedNetplan(t *testing.T) {
	restoreEnvAfterRun(t)
	root := changeAddressFixture(t)
	seedPlaneRuntime(t, root, "192.0.2.10", "198.51.100.10", "", "")
	writeAppliedNetplan(t, root, isolatedNetplanYAML("enp1s0", "enp8s0", "192.0.2.10/24", "198.51.100.10/24", "192.0.2.1"))
	priv.SetAddressOnInterfaceForTest(func(nic, ip string) bool {
		return nic == "enp8s0" && ip == "192.0.2.55"
	})
	t.Cleanup(priv.ClearAddressOnInterfaceForTest)
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })

	if code := run([]string{"change-mgmt-address", "192.0.2.55/24"}); code == 0 {
		t.Fatal("isolated mode must refuse a management address that is on the data NIC from applied netplan")
	}
	priv.SetAddressOnInterfaceForTest(func(nic, ip string) bool {
		return nic == "enp1s0" && ip == "198.51.100.55"
	})
	if code := run([]string{"change-data-address", "198.51.100.55/24"}); code == 0 {
		t.Fatal("isolated mode must refuse a data address that is on the management NIC from applied netplan")
	}
}

// W3-N-r4: live_address.go must not hardcode a NIC name (ens3 was the r1/r2 fallback).
func TestLiveAddressHasNoHardcodedEns3(t *testing.T) {
	src, err := os.ReadFile("live_address.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "ens3") {
		t.Fatal("live_address.go must not contain hardcoded ens3; read NICs from applied netplan")
	}
}
