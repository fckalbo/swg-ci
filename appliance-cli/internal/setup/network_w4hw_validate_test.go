package setup

import (
	"strings"
	"testing"
)

func TestValidateVLANRange(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Network.MgmtVLAN = "0"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("VLAN 0 must be refused")
	}
	d.Network.MgmtVLAN = "4095"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("VLAN 4095 must be refused")
	}
	d.Network.MgmtVLAN = "100"
	d.Network.DataVLAN = "200"
	d.Network.Mode = "isolated"
	d.Network.MgmtNIC = "ens3"
	d.Network.DataNIC = "ens4"
	d.Network.MgmtAddr = "192.0.2.10/24"
	d.Network.DataAddr = "198.51.100.10/24"
	if !CanAdvance(StepNetwork, d) {
		t.Fatalf("VLAN 100/200 should pass: %+v", ValidateStep(StepNetwork, d))
	}
}

func TestValidateMTURange(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Network.MgmtMTU = "1279"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("MTU 1279 must be refused")
	}
	d.Network.MgmtMTU = "9001"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("MTU 9001 must be refused")
	}
	d.Network.MgmtMTU = "1500"
	if !CanAdvance(StepNetwork, d) {
		t.Fatalf("MTU 1500 should pass: %+v", ValidateStep(StepNetwork, d))
	}
}

func TestValidateBondMemberCountAndMode(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Hardware = Hardware{
		CPUCores: 8, RAMGiB: 32, DiskGiB: 200, DiskKnown: true,
		NICCount: 2, NICs: []string{"ens3", "ens4"}, PhysicalNICCount: 2,
		NICInfos: []NICInfo{{Name: "ens3", Role: "member"}, {Name: "ens4", Role: "member"}},
	}
	d.Network.Mode = "linked"
	d.Network.MgmtNIC = "bond0"
	d.Network.MgmtBondMode = "active-backup"
	d.Network.MgmtBondMembers = []string{"ens3"} // only one
	if CanAdvance(StepNetwork, d) {
		t.Fatal("bond with one member must be refused")
	}
	d.Network.MgmtBondMembers = []string{"ens3", "ens4"}
	d.Network.MgmtBondMode = "balance-rr"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("unsupported bond mode must be refused")
	}
	d.Network.MgmtBondMode = "802.3ad"
	if !CanAdvance(StepNetwork, d) {
		t.Fatalf("802.3ad with two members should pass: %+v", ValidateStep(StepNetwork, d))
	}
}

func TestIsolatedRefusesTwoVLANsOnOneNIC(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Hardware.PhysicalNICCount = 1
	d.Hardware.NICCount = 1
	d.Hardware.NICs = []string{"ens3"}
	d.Network.Mode = "isolated"
	d.Network.MgmtNIC = "ens3"
	d.Network.DataNIC = "ens3"
	d.Network.MgmtVLAN = "10"
	d.Network.DataVLAN = "20"
	d.Network.MgmtAddr = "192.0.2.10/24"
	d.Network.DataAddr = "198.51.100.10/24"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("two VLANs on one NIC must not satisfy Isolated")
	}
	msg := ""
	for _, i := range ValidateStep(StepNetwork, d) {
		if i.Level == "error" {
			msg += i.Message + " "
		}
	}
	if !strings.Contains(strings.ToLower(msg), "nic") {
		t.Fatalf("error should mention NICs: %q", msg)
	}
}

func TestIsolatedRefusesOneBond(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Hardware = Hardware{
		CPUCores: 8, RAMGiB: 32, DiskGiB: 200, DiskKnown: true,
		NICCount: 2, NICs: []string{"ens3", "ens4"}, PhysicalNICCount: 2,
	}
	d.Network.Mode = "isolated"
	d.Network.MgmtNIC = "bond0"
	d.Network.DataNIC = "bond0"
	d.Network.MgmtBondMode = "active-backup"
	d.Network.MgmtBondMembers = []string{"ens3", "ens4"}
	d.Network.DataBondMode = "active-backup"
	d.Network.DataBondMembers = []string{"ens3", "ens4"}
	d.Network.MgmtAddr = "192.0.2.10/24"
	d.Network.DataAddr = "198.51.100.10/24"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("one bond for both roles must not satisfy Isolated")
	}
}

func TestRolesNeverShareBondMember(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Hardware = Hardware{
		CPUCores: 8, RAMGiB: 32, DiskGiB: 200, DiskKnown: true,
		NICCount: 3, NICs: []string{"ens3", "ens4", "ens5"}, PhysicalNICCount: 3,
	}
	d.Network.Mode = "isolated"
	d.Network.MgmtNIC = "bond0"
	d.Network.DataNIC = "bond1"
	d.Network.MgmtBondMode = "active-backup"
	d.Network.DataBondMode = "active-backup"
	d.Network.MgmtBondMembers = []string{"ens3", "ens4"}
	d.Network.DataBondMembers = []string{"ens4", "ens5"} // shared ens4
	d.Network.MgmtAddr = "192.0.2.10/24"
	d.Network.DataAddr = "198.51.100.10/24"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("roles must not share a bond member")
	}
}

func TestManagementAndDataNeverSameAddressThroughVLANBond(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Draft)
	}{
		{"vlan_same_host", func(d *Draft) {
			d.Network.Mode = "isolated"
			d.Network.MgmtNIC, d.Network.DataNIC = "ens3", "ens4"
			d.Network.MgmtVLAN, d.Network.DataVLAN = "10", "20"
			d.Network.MgmtAddr, d.Network.DataAddr = "192.0.2.10/24", "192.0.2.10/24"
		}},
		{"bond_same_host", func(d *Draft) {
			d.Hardware.PhysicalNICCount = 4
			d.Hardware.NICCount = 4
			d.Hardware.NICs = []string{"ens3", "ens4", "ens5", "ens6"}
			d.Network.Mode = "isolated"
			d.Network.MgmtNIC, d.Network.DataNIC = "bond0", "bond1"
			d.Network.MgmtBondMode, d.Network.DataBondMode = "active-backup", "active-backup"
			d.Network.MgmtBondMembers = []string{"ens3", "ens4"}
			d.Network.DataBondMembers = []string{"ens5", "ens6"}
			d.Network.MgmtAddr, d.Network.DataAddr = "198.51.100.1/24", "198.51.100.1/24"
		}},
		{"vlan_on_bond_same_host", func(d *Draft) {
			d.Hardware.PhysicalNICCount = 4
			d.Hardware.NICCount = 4
			d.Hardware.NICs = []string{"ens3", "ens4", "ens5", "ens6"}
			d.Network.Mode = "isolated"
			d.Network.MgmtNIC, d.Network.DataNIC = "bond0", "bond1"
			d.Network.MgmtBondMode, d.Network.DataBondMode = "802.3ad", "802.3ad"
			d.Network.MgmtBondMembers = []string{"ens3", "ens4"}
			d.Network.DataBondMembers = []string{"ens5", "ens6"}
			d.Network.MgmtVLAN, d.Network.DataVLAN = "100", "200"
			d.Network.MgmtAddr, d.Network.DataAddr = "10.0.0.1/24", "10.0.0.1/24"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := GoldenDraft(GoldenHardware())
			d.Hardware.PhysicalNICCount = 2
			tc.mut(&d)
			if CanAdvance(StepNetwork, d) {
				t.Fatalf("%s: management and data must not share a host address", tc.name)
			}
		})
	}
}
