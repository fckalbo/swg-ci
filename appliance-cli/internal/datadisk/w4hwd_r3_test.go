package datadisk

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// W4-HW-d r3 P1: any probe error must refuse (fail closed), including RootWholeDisk.

func TestValidateRefusesWhenRootWholeDiskErrors(t *testing.T) {
	f := &fakeProbe{rootDisk: "/dev/sda", sizeGiB: map[string]int{"/dev/sdb": DataDiskMinGiB}}
	p := f.hooks()
	p.RootWholeDisk = func() (string, error) { return "", errors.New("lsblk PKNAME failed") }
	if _, err := ValidateCandidate("/dev/sdb", p); err == nil {
		t.Fatal("RootWholeDisk error must refuse the candidate")
	}
}

func TestValidateRefusesWhenProbeErrors(t *testing.T) {
	cases := []struct {
		name  string
		patch func(*Probe)
	}{
		{"SysfsType", func(p *Probe) {
			p.SysfsType = func(string) (string, error) { return "", errors.New("lsblk TYPE failed") }
		}},
		{"IsMounted", func(p *Probe) {
			p.IsMounted = func(string) (bool, error) { return false, errors.New("findmnt failed") }
		}},
		{"HasPartitions", func(p *Probe) {
			p.HasPartitions = func(string) (bool, error) { return false, errors.New("lsblk parts failed") }
		}},
		{"HasSignature", func(p *Probe) {
			p.HasSignature = func(string) (bool, error) { return false, errors.New("wipefs -n failed") }
		}},
		{"SizeGiB", func(p *Probe) {
			p.SizeBytes = nil // force fallback to SizeGiB
			p.SizeGiB = func(string) (int, error) { return 0, errors.New("size read failed") }
		}},
		{"SizeBytes", func(p *Probe) {
			p.SizeBytes = func(string) (uint64, error) { return 0, errors.New("size bytes failed") }
		}},
		{"DeviceIdentity", func(p *Probe) {
			p.DeviceIdentity = func(string) (string, error) { return "", errors.New("no by-id/serial") }
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeProbe{rootDisk: "/dev/sda", sizeGiB: map[string]int{"/dev/sdb": DataDiskMinGiB}}
			p := f.hooks()
			tc.patch(&p)
			if _, err := ValidateCandidate("/dev/sdb", p); err == nil {
				t.Fatalf("%s error must refuse", tc.name)
			}
		})
	}
}

// W4-HW-d r3 P1: HMAC single-use approval bound to device identity.

func TestApprovalHMACRefusesForged(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "approval.key")
	if err := EnsureApprovalKey(keyPath); err != nil {
		t.Fatal(err)
	}
	ap := filepath.Join(dir, "approved")
	c := Candidate{Path: "/dev/sdb", Identity: "wwn-0xDEAD", SizeBytes: uint64(DataDiskMinGiB) * (1024 * 1024 * 1024)}
	if err := WriteApproval(ap, keyPath, c, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Tamper with the path field while keeping a plausible shape.
	raw, err := os.ReadFile(ap)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "/dev/sdb", "/dev/sdz", 1)
	if err := os.WriteFile(ap, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyApproval(ap, keyPath, Candidate{Path: "/dev/sdz", Identity: "wwn-0xDEAD", SizeBytes: c.SizeBytes}, time.Now()); err == nil {
		t.Fatal("forged approval must be refused")
	}
}

func TestApprovalHMACRefusesOtherDevice(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "approval.key")
	if err := EnsureApprovalKey(keyPath); err != nil {
		t.Fatal(err)
	}
	ap := filepath.Join(dir, "approved")
	c := Candidate{Path: "/dev/sdb", Identity: "wwn-0xAAAA", SizeBytes: uint64(DataDiskMinGiB) * (1024 * 1024 * 1024)}
	if err := WriteApproval(ap, keyPath, c, time.Now()); err != nil {
		t.Fatal(err)
	}
	other := Candidate{Path: "/dev/sdc", Identity: "wwn-0xBBBB", SizeBytes: c.SizeBytes}
	if err := VerifyApproval(ap, keyPath, other, time.Now()); err == nil {
		t.Fatal("approval for another device must be refused")
	}
}

func TestApprovalHMACRefusesStale(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "approval.key")
	if err := EnsureApprovalKey(keyPath); err != nil {
		t.Fatal(err)
	}
	ap := filepath.Join(dir, "approved")
	c := Candidate{Path: "/dev/sdb", Identity: "serial-XYZ", SizeBytes: uint64(DataDiskMinGiB) * (1024 * 1024 * 1024)}
	stale := time.Now().Add(-ApprovalMaxAge - time.Minute)
	if err := WriteApproval(ap, keyPath, c, stale); err != nil {
		t.Fatal(err)
	}
	if err := VerifyApproval(ap, keyPath, c, time.Now()); err == nil {
		t.Fatal("stale approval must be refused")
	}
}

func TestApprovalHMACRefusesReplayAfterConsume(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "approval.key")
	if err := EnsureApprovalKey(keyPath); err != nil {
		t.Fatal(err)
	}
	ap := filepath.Join(dir, "approved")
	c := Candidate{Path: "/dev/sdb", Identity: "wwn-0xCCCC", SizeBytes: uint64(DataDiskMinGiB) * (1024 * 1024 * 1024)}
	if err := WriteApproval(ap, keyPath, c, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyApproval(ap, keyPath, c, time.Now()); err != nil {
		t.Fatalf("fresh approval must verify: %v", err)
	}
	if err := ConsumeApproval(ap); err != nil {
		t.Fatal(err)
	}
	if err := VerifyApproval(ap, keyPath, c, time.Now()); err == nil {
		t.Fatal("replay after consume must be refused")
	}
}

func TestApprovalKeyMode0600(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "approval.key")
	if err := EnsureApprovalKey(keyPath); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("approval key mode=%o want 0600", st.Mode().Perm())
	}
}
