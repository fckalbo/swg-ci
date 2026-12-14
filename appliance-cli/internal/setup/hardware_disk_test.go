package setup

import (
	"os"
	"path/filepath"
	"testing"
)

func writeMounts(t *testing.T, root, dev string) {
	t.Helper()
	_ = os.WriteFile(root, []byte("/dev/"+dev+" / ext4 rw 0 0\n"), 0o644)
}

func writeBlockSize(t *testing.T, blockRoot, name string, sectors uint64) {
	t.Helper()
	dir := filepath.Join(blockRoot, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "size"), []byte(itoa(sectors)), 0o644)
}

func itoa(n uint64) string {
	return fmtUint(n)
}

func fmtUint(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func withHWTestRoots(t *testing.T, mounts, block string, fn func()) {
	t.Helper()
	SetHardwareRootsForTest(mounts, block)
	t.Cleanup(ResetHardwareRootsForTest)
	fn()
}

func TestRootDiskGiBsda2(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	mounts := filepath.Join(root, "mounts")
	writeMounts(t, mounts, "sda2")
	writeBlockSize(t, block, "sda", 2_000_000_000)
	withHWTestRoots(t, mounts, block, func() {
		g, ok := blockDeviceSizeGiB("/dev/sda2")
		if !ok || g < 900 {
			t.Fatalf("got %d ok=%v", g, ok)
		}
	})
}

func TestRootDiskGiBnvme0n1p2(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	mounts := filepath.Join(root, "mounts")
	writeMounts(t, mounts, "nvme0n1p2")
	writeBlockSize(t, block, "nvme0n1", 2000000000)
	withHWTestRoots(t, mounts, block, func() {
		g, ok := blockDeviceSizeGiB("/dev/nvme0n1p2")
		if !ok || g < 900 {
			t.Fatalf("got %d ok=%v", g, ok)
		}
	})
}

func TestRootDiskGiBmmcblk0p2(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	mounts := filepath.Join(root, "mounts")
	writeMounts(t, mounts, "mmcblk0p2")
	writeBlockSize(t, block, "mmcblk0", 50000000)
	withHWTestRoots(t, mounts, block, func() {
		g, ok := blockDeviceSizeGiB("/dev/mmcblk0p2")
		if !ok || g < 20 {
			t.Fatalf("got %d ok=%v", g, ok)
		}
	})
}

func TestRootDiskGiBDMOverSda3(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	mounts := filepath.Join(root, "mounts")
	writeMounts(t, mounts, "dm-0")
	writeBlockSize(t, block, "dm-0", 0)
	writeBlockSize(t, block, "sda", 800000000)
	dm := filepath.Join(block, "dm-0", "slaves")
	if err := os.MkdirAll(dm, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dm, "sda3"), []byte(""), 0o644)
	writeBlockSize(t, block, "sda3", 800000000)
	withHWTestRoots(t, mounts, block, func() {
		g, ok := rootDiskGiBFromSysfs()
		if !ok || g < 300 {
			t.Fatalf("got %d ok=%v", g, ok)
		}
	})
}

func TestRootDiskUnknownWhenMissing(t *testing.T) {
	root := t.TempDir()
	block := filepath.Join(root, "block")
	mounts := filepath.Join(root, "mounts")
	writeMounts(t, mounts, "mapper/missing")
	withHWTestRoots(t, mounts, block, func() {
		g, ok := rootDiskGiBFromSysfs()
		if ok || g != 0 {
			t.Fatalf("want unknown, got %d ok=%v", g, ok)
		}
	})
}

func TestBestPackIndexSkipsSizedWithUs(t *testing.T) {
	hw := Hardware{CPUCores: 4, RAMGiB: 8, DiskGiB: 50, DiskKnown: true}
	idx := BestPackIndex(hw)
	p := Packs()[idx]
	if p.SizedWithUs || p.ID != PackCommunityLite {
		t.Fatalf("got pack %s idx %d", p.ID, idx)
	}
}

func TestAssessFitDiskUnknownNotFail(t *testing.T) {
	hw := Hardware{CPUCores: 12, RAMGiB: 48, DiskGiB: 0, DiskKnown: false}
	p, _ := PackByID(PackCompany300)
	if AssessFit(hw, p) == FitFail {
		t.Fatal("unknown disk must not force fail")
	}
}
