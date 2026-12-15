package answers

import (
	"strings"
	"testing"
)

func TestExampleUsesNeutralPlaceholders(t *testing.T) {
	f := Example()
	if f.Network.Management.NIC == "ens3" || f.Network.Data.NIC == "ens3" {
		t.Fatalf("Example must not use ens3; got mgmt=%q data=%q", f.Network.Management.NIC, f.Network.Data.NIC)
	}
	if f.Storage.DataDisk == "/dev/sdb" || strings.HasPrefix(f.Storage.DataDisk, "/dev/sd") {
		t.Fatalf("Example must not use /dev/sdX; got %q", f.Storage.DataDisk)
	}
	if strings.TrimSpace(f.Network.Management.NIC) == "" || strings.TrimSpace(f.Storage.DataDisk) == "" {
		t.Fatal("Example must still set NIC and data disk placeholders")
	}
}

func TestSchemaAcceptsVLANBondMTUMAC(t *testing.T) {
	f := Example()
	f.Network.Management.MAC = "52:54:00:11:22:33"
	f.Network.Management.VLAN = 100
	f.Network.Management.MTU = 9000
	f.Network.Management.Bond = &Bond{
		Mode:    "active-backup",
		Members: []string{"eth0", "eth1"},
	}
	f.Network.Data.VLAN = 200
	f.Network.Data.MTU = 1500
	dir := t.TempDir()
	path := dir + "/answers.yaml"
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}
	got, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Network.Management.MAC != "52:54:00:11:22:33" || got.Network.Management.VLAN != 100 {
		t.Fatalf("round-trip MAC/VLAN: %+v", got.Network.Management)
	}
	if got.Network.Management.Bond == nil || got.Network.Management.Bond.Mode != "active-backup" {
		t.Fatalf("round-trip bond: %+v", got.Network.Management.Bond)
	}
	if got.Network.Management.MTU != 9000 || got.Network.Data.MTU != 1500 {
		t.Fatalf("round-trip MTU: mgmt=%d data=%d", got.Network.Management.MTU, got.Network.Data.MTU)
	}
}
