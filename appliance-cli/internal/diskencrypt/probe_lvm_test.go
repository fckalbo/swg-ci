package diskencrypt

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/blockdev/blockdevtest"
)

// W4-HW-d P1: with LVM inside LUKS, findmnt on / yields vg0-root; walk LV→PV→crypt→partition.
func TestRootSourceDeviceWalksLVMToLUKS(t *testing.T) {
	// Built appliance layout and the real util-linux 2.39 answers (tests/fixtures/blockdev): no PKNAME for
	// vg0-root, every descendant without -d. The old walk failed exactly here on proof33 (Setup stopped).
	blockdevtest.Install(t)
	got, err := RootSourceDevice()
	if err != nil {
		t.Fatalf("LVM walk must resolve LUKS device: %v", err)
	}
	if got != "/dev/vda3" {
		t.Fatalf("got %q, want /dev/vda3", got)
	}
}

func TestRootSourceDeviceLegacyCryptMapper(t *testing.T) {
	bin := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("findmnt", `echo /dev/mapper/cryptroot`)
	write("lsblk", `case "$*" in
  "-ndo TYPE /dev/mapper/cryptroot") echo crypt;;
  "-ndo NAME /dev/mapper/cryptroot") echo cryptroot;;
  *) exit 0;;
esac`)
	write("cryptsetup", `if [[ $1 == status ]]; then
  echo "  type:    LUKS2"
  echo "  device:  /dev/vda3"
  exit 0
fi
exit 1`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	got, err := RootSourceDevice()
	if err != nil {
		t.Fatal(err)
	}
	if got != "/dev/vda3" {
		t.Fatalf("got %q", got)
	}
}
