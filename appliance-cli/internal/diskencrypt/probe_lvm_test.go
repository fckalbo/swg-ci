package diskencrypt

import (
	"os"
	"path/filepath"
	"testing"
)

// W4-HW-d P1: with LVM inside LUKS, findmnt on / yields vg0-root; walk LV→PV→crypt→partition.
func TestRootSourceDeviceWalksLVMToLUKS(t *testing.T) {
	bin := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("findmnt", `case "$*" in
  *SOURCE*) echo /dev/mapper/vg0-root;;
  *) exit 1;;
esac`)
	write("lsblk", `case "$*" in
  "-no TYPE /dev/mapper/vg0-root"|"-no TYPE /dev/dm-1") echo lvm;;
  "-ndo PKNAME /dev/mapper/vg0-root"|"-ndo PKNAME /dev/dm-1") echo dm-0;;
  "-no TYPE /dev/dm-0"|"-no TYPE /dev/mapper/cryptroot") echo crypt;;
  "-no NAME /dev/dm-0"|"-no NAME /dev/mapper/cryptroot") echo cryptroot;;
  *) exit 0;;
esac`)
	write("cryptsetup", `if [[ $1 == status ]]; then
  case "$2" in
    vg0-root|vg0*) exit 1;;
    cryptroot|*)
      echo "  type:    LUKS2"
      echo "  device:  /dev/vda3"
      exit 0
      ;;
  esac
fi
exit 1`)

	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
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
  "-no TYPE /dev/mapper/cryptroot") echo crypt;;
  "-no NAME /dev/mapper/cryptroot") echo cryptroot;;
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
