package breakglass

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const lsblkSample = `{"blockdevices":[
 {"name":"/dev/vda","type":"disk","fstype":null,"rm":false,"tran":null,"mountpoint":null,"children":[
   {"name":"/dev/vda1","type":"part","fstype":"vfat","rm":false,"tran":null,"mountpoint":"/boot/efi"},
   {"name":"/dev/vda2","type":"part","fstype":"ext4","rm":false,"tran":null,"mountpoint":"/boot"},
   {"name":"/dev/vda3","type":"part","fstype":"crypto_LUKS","rm":false,"tran":null,"mountpoint":null}]},
 {"name":"/dev/vdb","type":"disk","fstype":"ext4","rm":false,"tran":null,"mountpoint":null},
 {"name":"/dev/sda","type":"disk","fstype":null,"rm":true,"tran":"usb","mountpoint":null,"children":[
   {"name":"/dev/sda1","type":"part","fstype":"vfat","rm":true,"tran":null,"mountpoint":null}]},
 {"name":"/dev/sr0","type":"rom","fstype":"iso9660","rm":true,"tran":"sata","mountpoint":null}
]}`

func TestParseLsblkPicksOnlyTheStick(t *testing.T) {
	devs, err := parseLsblk([]byte(lsblkSample))
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].Path != "/dev/sda1" || devs[0].FSType != "vfat" {
		t.Fatalf("devs=%+v", devs)
	}
	// Older lsblk prints rm as "1"/"0".
	devs, err = parseLsblk([]byte(`{"blockdevices":[{"name":"/dev/sdb","type":"disk","fstype":"exfat","rm":"1","tran":null,"mountpoint":null}]}`))
	if err != nil || len(devs) != 1 || devs[0].Path != "/dev/sdb" {
		t.Fatalf("devs=%+v err=%v", devs, err)
	}
	// A removable disk with something mounted is never picked.
	devs, _ = parseLsblk([]byte(`{"blockdevices":[{"name":"/dev/sdc","type":"disk","fstype":"vfat","rm":true,"tran":"usb","mountpoint":"/media/x"}]}`))
	if len(devs) != 0 {
		t.Fatalf("mounted stick picked: %+v", devs)
	}
}

func TestFindBundleOnDir(t *testing.T) {
	dir := t.TempDir()
	if _, err := findBundleOnDir(dir); !errors.Is(err, ErrNoUSBBundle) {
		t.Fatalf("empty: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, "case42.json"), []byte("{}"), 0o644)
	if _, err := findBundleOnDir(dir); !errors.Is(err, ErrNoUSBBundle) {
		t.Fatalf("json without sig: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, "case42.sig"), []byte("x"), 0o644)
	got, err := findBundleOnDir(dir)
	if err != nil || filepath.Base(got) != "case42.json" {
		t.Fatalf("got %q %v", got, err)
	}
	// A symlinked pair is ignored.
	_ = os.Symlink("/etc/passwd", filepath.Join(dir, "link.json"))
	_ = os.Symlink("/etc/passwd", filepath.Join(dir, "link.sig"))
	if got, err := findBundleOnDir(dir); err != nil || filepath.Base(got) != "case42.json" {
		t.Fatalf("symlink counted: %q %v", got, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "other.json"), []byte("{}"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "other.sig"), []byte("x"), 0o644)
	if _, err := findBundleOnDir(dir); !errors.Is(err, ErrManyUSBFiles) {
		t.Fatalf("two bundles: %v", err)
	}
}

// fakeUSB replaces lsblk/mount/umount with a directory standing in for the stick.
func fakeUSB(t *testing.T, devs []USBDevice, stick string) *[]string {
	t.Helper()
	var calls []string
	oldList, oldMount, oldUmount, oldDir := listUSBDevices, mountUSB, unmountUSB, usbMountDir
	mnt := filepath.Join(t.TempDir(), "mnt")
	listUSBDevices = func() ([]USBDevice, error) { return devs, nil }
	mountUSB = func(d USBDevice, dir string) error {
		calls = append(calls, "mount "+d.Path)
		if err := os.Remove(dir); err != nil {
			return err
		}
		return os.Symlink(stick, dir)
	}
	unmountUSB = func(dir string) error {
		calls = append(calls, "umount")
		return os.Remove(dir)
	}
	usbMountDir = func() string { return mnt }
	t.Cleanup(func() { listUSBDevices, mountUSB, unmountUSB, usbMountDir = oldList, oldMount, oldUmount, oldDir })
	return &calls
}

func TestInstallFromUSB(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	stick := t.TempDir()
	src := writeSignedBundle(t, dir, priv, validBundle("dep-testbox"))
	for _, p := range []string{src, SigPathForBundle(src)} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(stick, "support-case"+filepath.Ext(p)), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	calls := fakeUSB(t, []USBDevice{{Path: "/dev/sda1", FSType: "vfat"}}, stick)
	if err := InstallFromUSB(time.Now()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*calls, ",") != "mount /dev/sda1,umount" {
		t.Fatalf("calls=%v", *calls)
	}
	if _, err := os.Stat(ResolveAuthorizedKeysPath()); err != nil {
		t.Fatalf("not installed: %v", err)
	}
	if left, _ := os.ReadDir(filepath.Join(ResolveStateDir(), "incoming")); len(left) != 0 {
		t.Fatalf("incoming copies left behind: %v", left)
	}
}

func TestInstallFromUSBErrors(t *testing.T) {
	testHostEnv(t)
	fakeUSB(t, nil, t.TempDir())
	if err := InstallFromUSB(time.Now()); !errors.Is(err, ErrNoUSB) {
		t.Fatalf("no stick: %v", err)
	}
	fakeUSB(t, []USBDevice{{Path: "/dev/sda1", FSType: "vfat"}, {Path: "/dev/sdb1", FSType: "vfat"}}, t.TempDir())
	if err := InstallFromUSB(time.Now()); !errors.Is(err, ErrManyUSB) {
		t.Fatalf("two sticks: %v", err)
	}
	calls := fakeUSB(t, []USBDevice{{Path: "/dev/sda1", FSType: "vfat"}}, t.TempDir())
	if err := InstallFromUSB(time.Now()); !errors.Is(err, ErrNoUSBBundle) {
		t.Fatalf("empty stick: %v", err)
	}
	if strings.Join(*calls, ",") != "mount /dev/sda1,umount" {
		t.Fatalf("stick not unmounted after an error: %v", *calls)
	}
}

func TestInstallBundleDataRejectsOversize(t *testing.T) {
	testHostEnv(t)
	big := make([]byte, MaxBundleFileBytes+1)
	if err := InstallBundleData(big, []byte("x"), time.Now()); !errors.Is(err, ErrBundleTooLarge) {
		t.Fatalf("err=%v", err)
	}
	if err := InstallBundleData(nil, []byte("x"), time.Now()); !errors.Is(err, RefuseMissingField) {
		t.Fatalf("err=%v", err)
	}
}
