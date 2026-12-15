package datadisk

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fake probes for confinement tests (no real block devices).
type fakeProbe struct {
	realpath map[string]string
	rootDisk string
	sizeGiB  map[string]int
	mounted  map[string]bool
	hasSig   map[string]bool
	hasParts map[string]bool
	sysType  map[string]string // disk | part | ...
}

func (f *fakeProbe) hooks() Probe {
	return Probe{
		RealPath: func(p string) (string, error) {
			if f.realpath != nil {
				if v, ok := f.realpath[p]; ok {
					return v, nil
				}
			}
			if strings.Contains(p, "..") {
				return "", errors.New("bad path")
			}
			return p, nil
		},
		RootWholeDisk: func() (string, error) { return f.rootDisk, nil },
		SizeGiB: func(p string) (int, error) {
			if f.sizeGiB != nil {
				if v, ok := f.sizeGiB[p]; ok {
					return v, nil
				}
			}
			return DataDiskMinGiB, nil
		},
		SizeBytes: func(p string) (uint64, error) {
			if f.sizeGiB != nil {
				if v, ok := f.sizeGiB[p]; ok {
					return uint64(v) * bytesPerGiB, nil
				}
			}
			return uint64(DataDiskMinGiB) * bytesPerGiB, nil
		},
		IsMounted: func(p string) (bool, error) {
			if f.mounted != nil {
				return f.mounted[p], nil
			}
			return false, nil
		},
		HasSignature: func(p string) (bool, error) {
			if f.hasSig != nil {
				return f.hasSig[p], nil
			}
			return false, nil
		},
		HasPartitions: func(p string) (bool, error) {
			if f.hasParts != nil {
				return f.hasParts[p], nil
			}
			return false, nil
		},
		SysfsType: func(p string) (string, error) {
			if f.sysType != nil {
				if v, ok := f.sysType[p]; ok {
					return v, nil
				}
			}
			return "disk", nil
		},
		DeviceIdentity: func(p string) (string, error) {
			return "wwn-fake-" + filepath.Base(p), nil
		},
	}
}

func TestValidateRefusesTraversal(t *testing.T) {
	f := &fakeProbe{rootDisk: "/dev/sda"}
	if _, err := ValidateCandidate("/dev/../sda", f.hooks()); err == nil {
		t.Fatal("must refuse /dev/../sda")
	}
}

func TestValidateRefusesMapper(t *testing.T) {
	f := &fakeProbe{rootDisk: "/dev/sda"}
	if _, err := ValidateCandidate("/dev/mapper/cryptroot", f.hooks()); err == nil {
		t.Fatal("must refuse mapper")
	}
}

func TestValidateRefusesPartition(t *testing.T) {
	f := &fakeProbe{rootDisk: "/dev/sda", sysType: map[string]string{"/dev/sdb1": "part"}}
	if _, err := ValidateCandidate("/dev/sdb1", f.hooks()); err == nil {
		t.Fatal("must refuse partition")
	}
}

func TestValidateRefusesRootDisk(t *testing.T) {
	f := &fakeProbe{rootDisk: "/dev/sda"}
	if _, err := ValidateCandidate("/dev/sda", f.hooks()); err == nil {
		t.Fatal("must refuse the root disk")
	}
}

func TestValidateRefusesSymlinkToRoot(t *testing.T) {
	f := &fakeProbe{
		rootDisk: "/dev/sda",
		realpath: map[string]string{"/dev/sdb": "/dev/sda"},
	}
	if _, err := ValidateCandidate("/dev/sdb", f.hooks()); err == nil {
		t.Fatal("must refuse symlink that resolves to the root disk")
	}
}

func TestValidateRefusesTinyMountedSignedPartitioned(t *testing.T) {
	base := &fakeProbe{rootDisk: "/dev/sda", sizeGiB: map[string]int{"/dev/sdb": DataDiskMinGiB - 1}}
	if _, err := ValidateCandidate("/dev/sdb", base.hooks()); err == nil {
		t.Fatal("must refuse disk below 50 GB")
	}
	mounted := &fakeProbe{rootDisk: "/dev/sda", mounted: map[string]bool{"/dev/sdb": true}}
	if _, err := ValidateCandidate("/dev/sdb", mounted.hooks()); err == nil {
		t.Fatal("must refuse mounted disk")
	}
	sig := &fakeProbe{rootDisk: "/dev/sda", hasSig: map[string]bool{"/dev/sdb": true}}
	if _, err := ValidateCandidate("/dev/sdb", sig.hooks()); err == nil {
		t.Fatal("must refuse disk with filesystem/LUKS signature")
	}
	parts := &fakeProbe{rootDisk: "/dev/sda", hasParts: map[string]bool{"/dev/sdb": true}}
	if _, err := ValidateCandidate("/dev/sdb", parts.hooks()); err == nil {
		t.Fatal("must refuse disk with partitions")
	}
}

func TestValidateAcceptsEmptyWholeDisk(t *testing.T) {
	f := &fakeProbe{rootDisk: "/dev/sda", sizeGiB: map[string]int{"/dev/sdb": DataDiskMinGiB}}
	got, err := ValidateCandidate("/dev/sdb", f.hooks())
	if err != nil {
		t.Fatalf("empty whole disk must pass: %v", err)
	}
	if got != "/dev/sdb" {
		t.Fatalf("canonical=%q", got)
	}
}

func TestApprovalStampRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/approved"
	keyPath := dir + "/approval.key"
	c := Candidate{
		Path:      "/dev/sdb",
		Identity:  "wwn-fake-sdb",
		SizeBytes: uint64(DataDiskMinGiB) * bytesPerGiB,
	}
	if err := WriteApproval(path, keyPath, c, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, err := ReadApproval(path)
	if err != nil || got != "/dev/sdb" {
		t.Fatalf("got %q err=%v", got, err)
	}
	other := Candidate{Path: "/dev/sdc", Identity: "wwn-fake-sdc", SizeBytes: c.SizeBytes}
	if err := VerifyApproval(path, keyPath, other, time.Now()); err == nil {
		t.Fatal("mismatched device must fail VerifyApproval")
	}
	if err := VerifyApproval(path, keyPath, c, time.Now()); err != nil {
		t.Fatal(err)
	}
}
