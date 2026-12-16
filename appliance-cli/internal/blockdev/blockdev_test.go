package blockdev_test

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/blockdev"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/blockdev/blockdevtest"
)

// The fixture keeps the real util-linux 2.39 answers that broke W4-HW-d: no PKNAME for a dm node named
// alone, and every descendant without -d.
func TestFixtureKeepsRealLsblkBehaviour(t *testing.T) {
	blockdevtest.Install(t)
	out, _ := exec.Command("lsblk", "-ndo", "PKNAME", "/dev/mapper/vg0-root").Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Fatalf("fixture must print no PKNAME for vg0-root, got %q", out)
	}
	out, _ = exec.Command("lsblk", "-no", "TYPE", "/dev/dm-0").Output()
	if got := strings.Fields(string(out)); len(got) < 2 || got[0] != "crypt" {
		t.Fatalf("fixture must print the dm-0 subtree without -d, got %q", out)
	}
}

func TestParentWalksLVMInLUKS(t *testing.T) {
	blockdevtest.Install(t)
	for dev, want := range map[string]string{
		"/dev/mapper/vg0-root":   "dm-0",
		"/dev/dm-1":              "dm-0",
		"/dev/mapper/vg0-docker": "dm-0",
		"/dev/dm-0":              "vda3",
		"/dev/mapper/cryptroot":  "vda3",
		"/dev/vda3":              "vda",
	} {
		got, err := blockdev.Parent(dev)
		if err != nil || got != want {
			t.Fatalf("Parent(%s) = %q, %v; want %q", dev, got, err, want)
		}
	}
	if got, err := blockdev.Parent("/dev/vda"); err == nil {
		t.Fatalf("a whole disk has no parent, got %q", got)
	}
	if _, err := blockdev.Parent("/dev/nope"); err == nil {
		t.Fatal("an unknown device must refuse")
	}
}

func TestTypeAndNameAreTheDeviceItself(t *testing.T) {
	blockdevtest.Install(t)
	for dev, want := range map[string][2]string{
		"/dev/dm-0":            {"crypt", "cryptroot"},
		"/dev/mapper/vg0-root": {"lvm", "vg0-root"},
		"/dev/vda3":            {"part", "vda3"},
		"/dev/vda":             {"disk", "vda"},
	} {
		typ, err := blockdev.Type(dev)
		if err != nil || typ != want[0] {
			t.Fatalf("Type(%s) = %q, %v; want %q", dev, typ, err, want[0])
		}
		name, err := blockdev.Name(dev)
		if err != nil || name != want[1] {
			t.Fatalf("Name(%s) = %q, %v; want %q", dev, name, err, want[1])
		}
	}
}
