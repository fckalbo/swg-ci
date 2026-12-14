package setup

import (
	"os"
	"path/filepath"
	"testing"
)

func writeNetSys(t *testing.T, root string, ifaces map[string]map[string]string) {
	t.Helper()
	for name, files := range ifaces {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for k, v := range files {
			p := filepath.Join(dir, k)
			if k == "device" {
				if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestListNICsFiltersVirtual(t *testing.T) {
	root := t.TempDir()
	SetNICSysRootForTest(root)
	t.Cleanup(ResetNICSysRootForTest)
	writeNetSys(t, root, map[string]map[string]string{
		"lo":      {"type": "772"},
		"docker0": {"type": "1", "device": "1"},
		"ens3":    {"type": "1", "device": "1", "address": "52:54:00:ab:cd:ef", "operstate": "up", "speed": "1000"},
		"veth123": {"type": "1"},
		"vnet0":   {"type": "1", "device": "1"},
		"wg0":     {"type": "1", "device": "1"},
		"wlp2s0":  {"type": "1", "device": "1", "operstate": "up"},
	})
	got, err := ListNICs()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Name != "ens3" && got[1].Name != "ens3" {
		t.Fatalf("want ens3 in %+v", got)
	}
	if got[0].Name != "wlp2s0" && got[1].Name != "wlp2s0" {
		t.Fatalf("want wlp2s0 in %+v", got)
	}
}

func TestListNICsSkipsVnetAndWg(t *testing.T) {
	root := t.TempDir()
	SetNICSysRootForTest(root)
	t.Cleanup(ResetNICSysRootForTest)
	writeNetSys(t, root, map[string]map[string]string{
		"vnet0":  {"type": "1", "device": "1"},
		"wg0":    {"type": "1", "device": "1"},
		"wlp2s0": {"type": "1", "device": "1"},
	})
	got, err := ListNICs()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Name != "wlp2s0" {
		t.Fatalf("got %+v", got)
	}
}

func TestListNICsTwoPhysical(t *testing.T) {
	root := t.TempDir()
	SetNICSysRootForTest(root)
	t.Cleanup(ResetNICSysRootForTest)
	writeNetSys(t, root, map[string]map[string]string{
		"ens3": {"type": "1", "device": "1", "operstate": "up"},
		"ens4": {"type": "1", "device": "1", "operstate": "down"},
	})
	got, err := ListNICs()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestListBlockDevsSkipsRootAndRemovable(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	SetBlockSysRootForTest(block)
	t.Cleanup(ResetBlockSysRootForTest)
	for _, name := range []string{"sda", "sdb", "sr0"} {
		d := filepath.Join(block, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "size"), []byte("1000000"), 0o644)
	}
	_ = os.WriteFile(filepath.Join(block, "sda", "removable"), []byte("0"), 0o644)
	_ = os.WriteFile(filepath.Join(block, "sdb", "removable"), []byte("1"), 0o644)
	_ = os.WriteFile(filepath.Join(block, "sr0", "removable"), []byte("1"), 0o644)
	devs, err := ListBlockDevs("/dev/sda")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devs {
		if d.Path == "/dev/sda" || d.Removable {
			t.Fatalf("unexpected %+v", devs)
		}
	}
}
