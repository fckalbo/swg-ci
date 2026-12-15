package setup

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeImageSysfs builds the sysfs the r1 image has (packaging/image/http/user-data):
// / on /dev/mapper/cryptroot (dm-0), a LUKS mapping of vda3 on disk vda.
func fakeImageSysfs(t *testing.T, diskGiB, rootGiB uint64) (mounts, block string) {
	t.Helper()
	root := t.TempDir()
	mounts = filepath.Join(root, "mounts")
	block = filepath.Join(root, "block")
	classBlock := filepath.Join(root, "class-block")
	devices := filepath.Join(root, "devices", "pci0000:00", "virtio2", "block")
	mk := func(p string) {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		mk(filepath.Dir(p))
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		mk(filepath.Dir(name))
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	const gib = 1 << 30
	write(mounts, "/dev/mapper/cryptroot / ext4 rw,relatime 0 0\n/dev/vda2 /boot ext4 rw 0 0\n")
	// disk and its partitions
	write(filepath.Join(devices, "vda", "size"), fmtUint(diskGiB*gib/512)+"\n")
	for i, sz := range []uint64{1 << 20, 4 << 20, (diskGiB*gib - 2560<<20) / 512} {
		part := "vda" + fmtUint(uint64(i+1))
		write(filepath.Join(devices, "vda", part, "partition"), fmtUint(uint64(i+1))+"\n")
		write(filepath.Join(devices, "vda", part, "size"), fmtUint(sz)+"\n")
		link(filepath.Join(devices, "vda", part), filepath.Join(classBlock, part))
	}
	link(filepath.Join(devices, "vda"), filepath.Join(block, "vda"))
	link(filepath.Join(devices, "vda"), filepath.Join(classBlock, "vda"))
	// dm-0 = cryptroot over vda3
	dm := filepath.Join(root, "devices", "virtual", "block", "dm-0")
	write(filepath.Join(dm, "size"), fmtUint(rootGiB*gib/512)+"\n")
	write(filepath.Join(dm, "dm", "name"), "cryptroot\n")
	link(filepath.Join(classBlock, "vda3"), filepath.Join(dm, "slaves", "vda3"))
	link(dm, filepath.Join(block, "dm-0"))
	link(dm, filepath.Join(classBlock, "dm-0"))
	return mounts, block
}

// Coordinator item 8: the pack minimum is a disk size. Measuring "/" (statfs)
// showed 92 GB on a 96 GiB disk and refused a 120 GB disk for Community.
func TestRootDiskIsTheWholeDiskUnderCryptroot(t *testing.T) {
	mounts, block := fakeImageSysfs(t, 120, 116)
	withHWTestRoots(t, mounts, block, func() {
		g, ok := rootDiskGiBFromSysfs()
		if !ok || g != 120 {
			t.Fatalf("root disk = %d GiB ok=%v, want the 120 GiB disk", g, ok)
		}
		cap := detectDiskCapacity()
		if !cap.RootKnown || cap.RootGiB != 120 {
			t.Fatalf("capacity = %d known=%v, want 120", cap.RootGiB, cap.RootKnown)
		}
		p, _ := PackByID(PackCommunityStandard)
		if p.MinDiskGiB != 120 {
			t.Fatalf("Community pack-sheet minimum changed: %d", p.MinDiskGiB)
		}
		// W4-HW-d global floor is 150 GB: a measured 120 GiB disk must FitFail.
		hw := Hardware{CPUCores: 16, RAMGiB: 64, DiskGiB: cap.RootGiB, DiskKnown: cap.RootKnown}
		if AssessFit(hw, p) != FitFail {
			t.Fatalf("a %d GiB disk must FitFail under global floor %d", hw.DiskGiB, GlobalMinDiskGiB)
		}
	})
}

func TestRootDiskAboveGlobalFloorFitsCommunity(t *testing.T) {
	mounts, block := fakeImageSysfs(t, 200, 196)
	withHWTestRoots(t, mounts, block, func() {
		cap := detectDiskCapacity()
		hw := Hardware{CPUCores: 16, RAMGiB: 64, DiskGiB: cap.RootGiB, DiskKnown: cap.RootKnown}
		p, _ := PackByID(PackCommunityStandard)
		if AssessFit(hw, p) == FitFail {
			t.Fatalf("a %d GiB disk must fit Community (effective min %d)", hw.DiskGiB, EffectiveMinDiskGiB(p))
		}
	})
}

func TestRootDiskFallbackAddsLayoutAllowance(t *testing.T) {
	root := t.TempDir()
	mounts := filepath.Join(root, "mounts")
	_ = os.WriteFile(mounts, []byte("/dev/mapper/unknown / ext4 rw 0 0\n"), 0o644)
	old := statfsGiB
	statfsGiB = func(string) (int, bool) { return 116, true }
	t.Cleanup(func() { statfsGiB = old })
	withHWTestRoots(t, mounts, filepath.Join(root, "block"), func() {
		cap := detectDiskCapacity()
		if !cap.RootKnown || cap.RootGiB != 120 {
			t.Fatalf("fallback = %d known=%v, want 116+4", cap.RootGiB, cap.RootKnown)
		}
	})
}
