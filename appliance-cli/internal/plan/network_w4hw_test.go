package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderNetplanLegacyWithoutMACByteIdentical(t *testing.T) {
	d := Desired{
		MgmtNIC: "ens3", MgmtAddr: "192.0.2.11/24", DataAddr: "192.0.2.10/24",
		Gateway: "192.0.2.1", DNS: []string{"192.0.2.53"},
	}
	got := mustRender(t, d)
	want := "" +
		"network:\n  version: 2\n  ethernets:\n" +
		"    ens3:\n" +
		"      dhcp4: false\n" +
		"      addresses:\n" +
		"        - 192.0.2.11/24\n" +
		"        - 192.0.2.10/24\n" +
		"      routes:\n" +
		"        - to: default\n          via: 192.0.2.1\n" +
		"      nameservers:\n        addresses:\n" +
		"          - 192.0.2.53\n"
	if got != want {
		t.Fatalf("legacy desired state without MAC must stay byte-identical\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderNetplanMACMatchAndSetName(t *testing.T) {
	y := mustRender(t, Desired{
		MgmtNIC: "ens3", MgmtMAC: "52:54:00:11:22:33",
		MgmtAddr: "192.0.2.11/24", DataAddr: "192.0.2.10/24",
	})
	for _, want := range []string{
		"    ens3:\n",
		"      match:\n        macaddress: \"52:54:00:11:22:33\"\n",
		"      set-name: ens3\n",
		"      dhcp4: false\n",
		"        - 192.0.2.11/24\n",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("missing %q in:\n%s", want, y)
		}
	}
}

func TestRenderNetplanLookupMACFailClosed(t *testing.T) {
	root := t.TempDir()
	SetNetplanSysfsRootForTest(root)
	t.Cleanup(ResetNetplanSysfsRootForTest)
	// NIC directory exists but no address file → missing MAC.
	if err := os.MkdirAll(filepath.Join(root, "ens3"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := RenderNetplanYAML(Desired{
		LookupMAC: true, MgmtNIC: "ens3", MgmtAddr: "192.0.2.11/24",
	})
	if err == nil {
		t.Fatal("LookupMAC with missing sysfs MAC must fail closed")
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "mac") {
		t.Fatalf("error should mention MAC: %v", err)
	}
}

func TestRenderNetplanLookupMACFromSysfs(t *testing.T) {
	root := t.TempDir()
	SetNetplanSysfsRootForTest(root)
	t.Cleanup(ResetNetplanSysfsRootForTest)
	dir := filepath.Join(root, "ens3")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "address"), []byte("52:54:00:aa:bb:cc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	y := mustRender(t, Desired{
		LookupMAC: true, MgmtNIC: "ens3", MgmtAddr: "192.0.2.10/24",
	})
	if !strings.Contains(y, "macaddress: \"52:54:00:aa:bb:cc\"") || !strings.Contains(y, "set-name: ens3") {
		t.Fatalf("expected MAC pin from sysfs:\n%s", y)
	}
}

func TestRenderNetplanVLAN(t *testing.T) {
	y := mustRender(t, Desired{
		MgmtNIC: "ens3", MgmtVLAN: 100, MgmtAddr: "192.0.2.11/24", DataAddr: "192.0.2.10/24",
	})
	if !strings.Contains(y, "  vlans:\n") {
		t.Fatalf("expected vlans section:\n%s", y)
	}
	if !strings.Contains(y, "      id: 100\n") || !strings.Contains(y, "      link: ens3\n") {
		t.Fatalf("expected vlan id/link:\n%s", y)
	}
	// Parent carries no addresses when VLAN carries the role.
	eth := y
	if i := strings.Index(y, "  vlans:"); i >= 0 {
		eth = y[:i]
	}
	if strings.Contains(eth, "addresses:") {
		t.Fatalf("parent NIC must not carry addresses when VLAN is set:\n%s", y)
	}
	if !strings.Contains(y, "        - 192.0.2.11/24\n") {
		t.Fatalf("role address must be on the VLAN:\n%s", y)
	}
}

func TestRenderNetplanBondActiveBackup(t *testing.T) {
	y := mustRender(t, Desired{
		MgmtNIC: "bond0", MgmtBondMode: "active-backup",
		MgmtBondMembers: []string{"ens3", "ens4"},
		MgmtAddr:        "192.0.2.11/24", DataAddr: "192.0.2.10/24",
	})
	for _, want := range []string{
		"  bonds:\n",
		"    bond0:\n",
		"      interfaces:\n        - ens3\n        - ens4\n",
		"      parameters:\n        mode: active-backup\n",
		"        - 192.0.2.11/24\n",
	} {
		if !strings.Contains(y, want) {
			t.Fatalf("missing %q in:\n%s", want, y)
		}
	}
}

func TestRenderNetplanBond8023ad(t *testing.T) {
	y := mustRender(t, Desired{
		NetMode: "isolated", MgmtNIC: "bond0", DataNIC: "bond1",
		MgmtBondMode: "802.3ad", MgmtBondMembers: []string{"ens3", "ens4"},
		DataBondMode: "802.3ad", DataBondMembers: []string{"ens5", "ens6"},
		MgmtAddr: "192.0.2.11/24", DataAddr: "198.51.100.10/24",
	})
	if !strings.Contains(y, "mode: 802.3ad") {
		t.Fatalf("expected 802.3ad:\n%s", y)
	}
	if !strings.Contains(y, "    bond1:\n") {
		t.Fatalf("expected data bond:\n%s", y)
	}
}

func TestRenderNetplanMTU(t *testing.T) {
	y := mustRender(t, Desired{
		MgmtNIC: "ens3", MgmtMTU: 9000, MgmtAddr: "192.0.2.11/24",
	})
	if !strings.Contains(y, "      mtu: 9000\n") {
		t.Fatalf("expected mtu on role NIC:\n%s", y)
	}
}

func TestRenderNetplanMTUOnVLAN(t *testing.T) {
	y := mustRender(t, Desired{
		MgmtNIC: "ens3", MgmtVLAN: 200, MgmtMTU: 1280, MgmtAddr: "192.0.2.11/24",
	})
	vlanIdx := strings.Index(y, "  vlans:")
	if vlanIdx < 0 {
		t.Fatalf("expected vlan:\n%s", y)
	}
	if !strings.Contains(y[vlanIdx:], "mtu: 1280") {
		t.Fatalf("mtu must be on the VLAN that carries the role:\n%s", y)
	}
}
