package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkChangedDetectsVLANBondMTUMAC(t *testing.T) {
	base := Desired{
		NetMode: "isolated", MgmtNIC: "ens3", DataNIC: "ens4",
		MgmtAddr: "192.0.2.10/24", DataAddr: "198.51.100.10/24", Gateway: "192.0.2.1",
		MgmtMAC: "52:54:00:11:22:33", DataMAC: "52:54:00:44:55:66",
		MgmtVLAN: 100, DataVLAN: 200,
		MgmtMTU: 1500, DataMTU: 9000,
		MgmtBondMode: "active-backup", MgmtBondMembers: []string{"ens3", "ens5"},
		DataBondMode: "802.3ad", DataBondMembers: []string{"ens4", "ens6"},
	}
	cur := Current{
		NetMode: base.NetMode, MgmtNIC: base.MgmtNIC, DataNIC: base.DataNIC,
		MgmtAddr: base.MgmtAddr, DataAddr: base.DataAddr, Gateway: base.Gateway,
		MgmtMAC: base.MgmtMAC, DataMAC: base.DataMAC,
		MgmtVLAN: base.MgmtVLAN, DataVLAN: base.DataVLAN,
		MgmtMTU: base.MgmtMTU, DataMTU: base.DataMTU,
		MgmtBondMode: base.MgmtBondMode, MgmtBondMembers: append([]string{}, base.MgmtBondMembers...),
		DataBondMode: base.DataBondMode, DataBondMembers: append([]string{}, base.DataBondMembers...),
	}
	if NetworkChanged(cur, base) {
		t.Fatal("identical Current/Desired must not report changed")
	}
	cases := []struct {
		name string
		mut  func(*Desired)
	}{
		{"mgmt_vlan", func(d *Desired) { d.MgmtVLAN = 101 }},
		{"data_vlan", func(d *Desired) { d.DataVLAN = 201 }},
		{"mgmt_bond_mode", func(d *Desired) { d.MgmtBondMode = "802.3ad" }},
		{"data_bond_mode", func(d *Desired) { d.DataBondMode = "active-backup" }},
		{"mgmt_bond_members", func(d *Desired) { d.MgmtBondMembers = []string{"ens3", "ens7"} }},
		{"data_bond_members", func(d *Desired) { d.DataBondMembers = []string{"ens4", "ens8"} }},
		{"mgmt_mtu", func(d *Desired) { d.MgmtMTU = 1280 }},
		{"data_mtu", func(d *Desired) { d.DataMTU = 1500 }},
		{"mgmt_mac", func(d *Desired) { d.MgmtMAC = "52:54:00:aa:bb:cc" }},
		{"data_mac", func(d *Desired) { d.DataMAC = "52:54:00:dd:ee:ff" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := base
			d.MgmtBondMembers = append([]string{}, base.MgmtBondMembers...)
			d.DataBondMembers = append([]string{}, base.DataBondMembers...)
			tc.mut(&d)
			if !NetworkChanged(cur, d) {
				t.Fatalf("%s change must be detected by NetworkChanged", tc.name)
			}
		})
	}
}

func TestWriteNetworkStagingFailClosedMissingMAC(t *testing.T) {
	stagingEnv(t)
	root := t.TempDir()
	SetNetplanSysfsRootForTest(root)
	t.Cleanup(ResetNetplanSysfsRootForTest)
	if err := os.MkdirAll(filepath.Join(root, "ens3"), 0o755); err != nil {
		t.Fatal(err)
	}
	// No address file → production staging must refuse, not render name-only.
	err := WriteNetworkStaging(Desired{
		MgmtNIC: "ens3", MgmtAddr: "192.0.2.11/24", DataAddr: "192.0.2.10/24",
	})
	if err == nil {
		t.Fatal("production WriteNetworkStaging must fail closed when MAC is missing")
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "ens3") {
		t.Fatalf("error must name the NIC: %v", err)
	}
	if !strings.Contains(low, "mac") {
		t.Fatalf("error must mention MAC: %v", err)
	}
}

func TestBondMemberEthernetsSortedDeterministic(t *testing.T) {
	d := Desired{
		MgmtNIC: "bond0", MgmtBondMode: "active-backup",
		MgmtBondMembers: []string{"ens9", "ens2", "ens5"},
		MgmtAddr:        "192.0.2.11/24",
		MgmtMAC:         "", // members rendered as ethernets without role MAC
	}
	a := mustRender(t, d)
	b := mustRender(t, d)
	if a != b {
		t.Fatalf("bond member ethernets must be deterministic across renders\n---a---\n%s\n---b---\n%s", a, b)
	}
	// Members appear in sorted order in the ethernets section.
	eth := a
	if i := strings.Index(a, "  bonds:"); i >= 0 {
		eth = a[:i]
	}
	pos2 := strings.Index(eth, "    ens2:\n")
	pos5 := strings.Index(eth, "    ens5:\n")
	pos9 := strings.Index(eth, "    ens9:\n")
	if pos2 < 0 || pos5 < 0 || pos9 < 0 || !(pos2 < pos5 && pos5 < pos9) {
		t.Fatalf("bond member ethernets must be sorted: ens2=%d ens5=%d ens9=%d\n%s", pos2, pos5, pos9, a)
	}
}
