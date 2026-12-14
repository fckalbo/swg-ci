package priv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func r4LiveRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	state := filepath.Join(root, "run", "amastan")
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_APPLY_STATEDIR", state)
	return root
}

func writeRuntimeIPs(t *testing.T, root, mgmt, data string) {
	t.Helper()
	dir := filepath.Join(root, "etc", "amastan")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	body := "SWG_MGMT_IP='" + mgmt + "'\nSWG_DATA_IP='" + data + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "runtime.env"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadAppliedPlaneNetworkRefusesMissing(t *testing.T) {
	_ = r4LiveRoot(t)
	writeRuntimeIPs(t, LiveRoot(), "192.0.2.10", "198.51.100.10")
	_, err := LoadAppliedPlaneNetwork()
	if err == nil {
		t.Fatal("missing applied netplan must be refused")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "netplan") &&
		!strings.Contains(strings.ToLower(err.Error()), "network") {
		t.Fatalf("refusal should name netplan/network, got %v", err)
	}
}

func TestLoadAppliedPlaneNetworkLinkedAndIsolated(t *testing.T) {
	root := r4LiveRoot(t)
	writeRuntimeIPs(t, root, "192.0.2.10", "198.51.100.10")
	dir := filepath.Join(root, "etc", "netplan")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	linked := "" +
		"network:\n  version: 2\n  ethernets:\n" +
		"    enp1s0:\n      dhcp4: false\n      addresses:\n" +
		"        - 192.0.2.10/24\n        - 198.51.100.10/24\n" +
		"      routes:\n        - to: default\n          via: 192.0.2.1\n" +
		"      nameservers:\n        addresses:\n          - 192.0.2.53\n"
	if err := os.WriteFile(filepath.Join(dir, "99-amastan.yaml"), []byte(linked), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadAppliedPlaneNetwork()
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "linked" || got.MgmtNIC != "enp1s0" || got.DataNIC != "enp1s0" {
		t.Fatalf("linked: %+v", got)
	}
	if got.Gateway != "192.0.2.1" || len(got.DNS) != 1 || got.DNS[0] != "192.0.2.53" {
		t.Fatalf("gateway/dns: %+v", got)
	}

	isolated := "" +
		"network:\n  version: 2\n  ethernets:\n" +
		"    enp1s0:\n      dhcp4: false\n      addresses:\n        - 192.0.2.10/24\n" +
		"      routes:\n        - to: default\n          via: 192.0.2.1\n" +
		"    enp8s0:\n      dhcp4: false\n      addresses:\n        - 198.51.100.10/24\n"
	if err := os.WriteFile(filepath.Join(dir, "99-amastan.yaml"), []byte(isolated), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = LoadAppliedPlaneNetwork()
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "isolated" || got.MgmtNIC != "enp1s0" || got.DataNIC != "enp8s0" {
		t.Fatalf("isolated: %+v", got)
	}
}

func TestRefusePlaneAddressChangeFailsClosedWithoutNetplan(t *testing.T) {
	root := r4LiveRoot(t)
	writeRuntimeIPs(t, root, "192.0.2.10", "198.51.100.10")
	err := RefusePlaneAddressChange("mgmt", "192.0.2.20/24")
	if err == nil {
		t.Fatal("RefusePlaneAddressChange must fail closed when NICs/mode cannot be read")
	}
}
