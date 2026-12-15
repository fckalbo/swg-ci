// Package datadisk confines the second-disk enrol path (W4-HW-d).
// ONE shared validator used by Setup and amastan-priv data-disk-enrol;
// the shell enrol script refuses anything this validator did not approve
// (HMAC single-use token) and independently re-runs every check fail-closed.
package datadisk

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DataDiskMinGiB is the smallest empty extra disk Setup/priv will encrypt (W4-HW-d).
const DataDiskMinGiB = 50

const bytesPerGiB = 1024 * 1024 * 1024

// ApprovalRelPath is where the priv verb writes the HMAC approval after ValidateCandidate.
const ApprovalRelPath = "run/amastan/data-disk-approved"

// ApprovalKeyRelPath is the HMAC key (0600, root-only) under /var/lib/amastan.
const ApprovalKeyRelPath = "var/lib/amastan/data-disk-approval.key"

// ApprovalMaxAge is how long a stamped approval remains valid (single enrol window).
const ApprovalMaxAge = 15 * time.Minute

// Whole-disk path shapes: /dev/sdX, /dev/vdX, /dev/nvmeXnY, /dev/xvdX (no partitions).
var (
	reSD   = regexp.MustCompile(`^/dev/sd[a-z]+$`)
	reVD   = regexp.MustCompile(`^/dev/vd[a-z]+$`)
	reXVD  = regexp.MustCompile(`^/dev/xvd[a-z]+$`)
	reNVMe = regexp.MustCompile(`^/dev/nvme[0-9]+n[0-9]+$`)
)

// Candidate is a confined empty whole disk ready for enrol (identity-bound).
type Candidate struct {
	Path      string
	Identity  string
	SizeBytes uint64
}

// Probe injects block-device checks for tests (fakes only — never touch a real disk in CI).
type Probe struct {
	RealPath       func(string) (string, error)
	RootWholeDisk  func() (string, error)
	SizeGiB        func(string) (int, error)
	SizeBytes      func(string) (uint64, error)
	IsMounted      func(string) (bool, error)
	HasSignature   func(string) (bool, error)
	HasPartitions  func(string) (bool, error)
	SysfsType      func(string) (string, error)
	DeviceIdentity func(string) (string, error)
}

// DefaultProbe returns live host probes (blkid/wipefs/lsblk/sysfs).
func DefaultProbe() Probe {
	return Probe{
		RealPath:       realPathNoDotDot,
		RootWholeDisk:  rootWholeDiskLive,
		SizeGiB:        sizeGiBLive,
		SizeBytes:      sizeBytesLive,
		IsMounted:      isMountedLive,
		HasSignature:   hasSignatureLive,
		HasPartitions:  hasPartitionsLive,
		SysfsType:      sysfsTypeLive,
		DeviceIdentity: deviceIdentityLive,
	}
}

// ValidateShape is the argument-grammar half of confinement (used by priv.Parse).
// It refuses .., mapper/loop/dm, and non-whole-disk paths without touching the block layer.
func ValidateShape(path string) error {
	path = strings.TrimSpace(path)
	if path == "" || path == "none" {
		return fmt.Errorf("choose a data disk")
	}
	if !strings.HasPrefix(path, "/dev/") {
		return fmt.Errorf("data disk must be /dev/…")
	}
	if strings.Contains(path, "..") {
		return fmt.Errorf("data disk path must not contain ..")
	}
	base := filepath.Base(path)
	if strings.HasPrefix(base, "loop") || strings.HasPrefix(base, "dm-") || strings.HasPrefix(base, "ram") {
		return fmt.Errorf("data disk cannot be a loop, ram, or dm device")
	}
	if strings.HasPrefix(path, "/dev/mapper/") {
		return fmt.Errorf("data disk cannot be a device-mapper path")
	}
	// Stable by-id / by-path links are OK at Parse time; ValidateCandidate must
	// realpath them to a whole disk (/dev/sdX, /dev/vdX, /dev/nvmeXnY, /dev/xvdX).
	if isStableDiskLink(path) {
		return nil
	}
	if !isWholeDiskPath(path) {
		return fmt.Errorf("data disk must be a whole disk (/dev/sdX, /dev/vdX, /dev/nvmeXnY, /dev/xvdX), not a partition or mapper")
	}
	return nil
}

func isStableDiskLink(path string) bool {
	return strings.HasPrefix(path, "/dev/disk/by-id/") ||
		strings.HasPrefix(path, "/dev/disk/by-path/") ||
		strings.HasPrefix(path, "/dev/disk/by-uuid/")
}

// ValidateCandidate resolves and confines a data-disk candidate.
// Rules (CTO): realpath (no .. / symlink tricks), whole disk only, never the root
// LUKS/LVM parent disk, no partitions, no FS/LUKS signature, not mounted, not
// mapper/loop/dm, size >= 50 GB. ANY probe error refuses (fail closed).
func ValidateCandidate(path string, p Probe) (string, error) {
	c, err := ValidateCandidateInfo(path, p)
	if err != nil {
		return "", err
	}
	return c.Path, nil
}

// ValidateCandidateInfo is ValidateCandidate plus identity and size for HMAC approval.
func ValidateCandidateInfo(path string, p Probe) (Candidate, error) {
	var empty Candidate
	if err := ValidateShape(path); err != nil {
		return empty, err
	}

	realPathFn := p.RealPath
	if realPathFn == nil {
		realPathFn = realPathNoDotDot
	}
	canon, err := realPathFn(path)
	if err != nil {
		return empty, fmt.Errorf("resolve data disk: %w", err)
	}
	canon = strings.TrimSpace(canon)
	if canon == "" {
		return empty, fmt.Errorf("resolve data disk: empty path")
	}
	if strings.Contains(canon, "..") {
		return empty, fmt.Errorf("data disk path must not contain ..")
	}
	if !isWholeDiskPath(canon) {
		return empty, fmt.Errorf("data disk must be a whole disk (/dev/sdX, /dev/vdX, /dev/nvmeXnY, /dev/xvdX), not a partition or mapper")
	}

	rootFn := p.RootWholeDisk
	if rootFn == nil {
		rootFn = rootWholeDiskLive
	}
	rootDisk, err := rootFn()
	if err != nil {
		return empty, fmt.Errorf("cannot resolve system disk: %w", err)
	}
	rootDisk = strings.TrimSpace(rootDisk)
	if rootDisk == "" {
		return empty, fmt.Errorf("cannot resolve system disk")
	}
	if canon == rootDisk || filepath.Base(canon) == filepath.Base(rootDisk) {
		return empty, fmt.Errorf("the system disk cannot be the data disk")
	}

	typeFn := p.SysfsType
	if typeFn == nil {
		typeFn = sysfsTypeLive
	}
	typ, err := typeFn(canon)
	if err != nil {
		return empty, fmt.Errorf("data disk type probe failed: %w", err)
	}
	if typ == "" {
		return empty, fmt.Errorf("data disk type probe returned empty")
	}
	if typ != "disk" {
		return empty, fmt.Errorf("data disk must be a whole disk, got type %s", typ)
	}

	mountFn := p.IsMounted
	if mountFn == nil {
		mountFn = isMountedLive
	}
	mounted, err := mountFn(canon)
	if err != nil {
		return empty, fmt.Errorf("data disk mount probe failed: %w", err)
	}
	if mounted {
		return empty, fmt.Errorf("data disk is mounted; refuse to wipe")
	}

	partFn := p.HasPartitions
	if partFn == nil {
		partFn = hasPartitionsLive
	}
	hasParts, err := partFn(canon)
	if err != nil {
		return empty, fmt.Errorf("data disk partition probe failed: %w", err)
	}
	if hasParts {
		return empty, fmt.Errorf("data disk has partitions; refuse to wipe")
	}

	sigFn := p.HasSignature
	if sigFn == nil {
		sigFn = hasSignatureLive
	}
	hasSig, err := sigFn(canon)
	if err != nil {
		return empty, fmt.Errorf("data disk signature probe failed: %w", err)
	}
	if hasSig {
		return empty, fmt.Errorf("data disk has a filesystem or LUKS signature; refuse to wipe")
	}

	var sizeBytes uint64
	if p.SizeBytes != nil {
		sizeBytes, err = p.SizeBytes(canon)
		if err != nil {
			return empty, fmt.Errorf("data disk size: %w", err)
		}
	} else {
		sizeFn := p.SizeGiB
		if sizeFn == nil {
			sizeFn = sizeGiBLive
		}
		sz, err := sizeFn(canon)
		if err != nil {
			return empty, fmt.Errorf("data disk size: %w", err)
		}
		if sz < 0 {
			return empty, fmt.Errorf("data disk size: negative")
		}
		sizeBytes = uint64(sz) * bytesPerGiB
	}
	sizeGiB := int(sizeBytes / bytesPerGiB)
	if sizeGiB < DataDiskMinGiB {
		return empty, fmt.Errorf("data disk is %d GB; need at least %d GB", sizeGiB, DataDiskMinGiB)
	}

	idFn := p.DeviceIdentity
	if idFn == nil {
		idFn = deviceIdentityLive
	}
	identity, err := idFn(canon)
	if err != nil {
		return empty, fmt.Errorf("data disk identity: %w", err)
	}
	identity = strings.TrimSpace(identity)
	if identity == "" {
		return empty, fmt.Errorf("data disk identity: empty")
	}

	return Candidate{Path: canon, Identity: identity, SizeBytes: sizeBytes}, nil
}

func isWholeDiskPath(p string) bool {
	return reSD.MatchString(p) || reVD.MatchString(p) || reXVD.MatchString(p) || reNVMe.MatchString(p)
}

func realPathNoDotDot(p string) (string, error) {
	if strings.Contains(p, "..") {
		return "", fmt.Errorf("path contains ..")
	}
	// Prefer Lstat+EvalSymlinks without requiring the node to exist in tests.
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(p)
			if err != nil {
				return "", err
			}
			if !strings.HasPrefix(target, "/dev/") {
				return "", fmt.Errorf("symlink target not under /dev")
			}
			return target, nil
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		return abs, nil
	}
	// Device node may be absent in unit tests — still normalize cleanly.
	clean := filepath.Clean(p)
	if strings.Contains(clean, "..") || clean != p && strings.Contains(p, "..") {
		return "", fmt.Errorf("path contains ..")
	}
	if clean != p {
		// Clean collapsed something unusual.
		if !isWholeDiskPath(clean) && strings.Contains(p, "..") {
			return "", fmt.Errorf("path contains ..")
		}
	}
	return clean, nil
}

func rootWholeDiskLive() (string, error) {
	out, err := exec.Command("findmnt", "-n", "-o", "SOURCE", "/").Output()
	if err != nil {
		return "", err
	}
	cur := strings.TrimSpace(string(out))
	for i := 0; i < 8; i++ {
		typOut, err := exec.Command("lsblk", "-no", "TYPE", cur).Output()
		if err != nil {
			return "", fmt.Errorf("lsblk TYPE %s: %w", cur, err)
		}
		typ := strings.TrimSpace(string(typOut))
		switch typ {
		case "crypt":
			name := strings.TrimPrefix(cur, "/dev/mapper/")
			if name == cur {
				nameOut, err := exec.Command("lsblk", "-no", "NAME", cur).Output()
				if err != nil {
					return "", fmt.Errorf("lsblk NAME %s: %w", cur, err)
				}
				name = strings.TrimSpace(string(nameOut))
			}
			st, err := exec.Command("cryptsetup", "status", name).Output()
			if err != nil {
				return "", err
			}
			part := ""
			for _, line := range strings.Split(string(st), "\n") {
				if strings.Contains(line, "device:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						part = fields[1]
					}
				}
			}
			if part == "" {
				return "", fmt.Errorf("crypt device under %s not found", cur)
			}
			cur = part
			continue
		case "lvm":
			parent, err := exec.Command("lsblk", "-ndo", "PKNAME", cur).Output()
			if err != nil {
				return "", err
			}
			pk := strings.TrimSpace(string(parent))
			if pk == "" {
				return "", fmt.Errorf("LVM parent for %s not found", cur)
			}
			cur = "/dev/" + pk
			continue
		case "part":
			parent, err := exec.Command("lsblk", "-ndo", "PKNAME", cur).Output()
			if err != nil {
				return "", err
			}
			pk := strings.TrimSpace(string(parent))
			if pk == "" {
				return "", fmt.Errorf("disk under partition %s not found", cur)
			}
			return "/dev/" + pk, nil
		case "disk":
			return cur, nil
		default:
			parent, err := exec.Command("lsblk", "-ndo", "PKNAME", cur).Output()
			if err != nil {
				return "", fmt.Errorf("lsblk PKNAME %s: %w", cur, err)
			}
			pk := strings.TrimSpace(string(parent))
			if pk == "" {
				return "", fmt.Errorf("cannot resolve root whole disk from %s (type %s)", cur, typ)
			}
			cur = "/dev/" + pk
		}
	}
	return "", fmt.Errorf("cannot resolve root whole disk from %s", cur)
}

func sizeBytesLive(dev string) (uint64, error) {
	base := filepath.Base(dev)
	data, err := os.ReadFile(filepath.Join("/sys/block", base, "size"))
	if err != nil {
		out, err2 := exec.Command("lsblk", "-bno", "SIZE", dev).Output()
		if err2 != nil {
			return 0, err
		}
		n, err3 := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
		if err3 != nil {
			return 0, err3
		}
		return n, nil
	}
	sectors, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, err
	}
	return sectors * 512, nil
}

func sizeGiBLive(dev string) (int, error) {
	n, err := sizeBytesLive(dev)
	if err != nil {
		return 0, err
	}
	return int(n / bytesPerGiB), nil
}

func isMountedLive(dev string) (bool, error) {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == dev {
			return true, nil
		}
	}
	// Also refuse if findmnt reports the device (covers aliased paths).
	if _, err := exec.LookPath("findmnt"); err == nil {
		out, err := exec.Command("findmnt", "-n", "-S", dev).Output()
		if err == nil {
			if strings.TrimSpace(string(out)) != "" {
				return true, nil
			}
			return false, nil
		}
		// findmnt exits 1 when not mounted — success for us. Any other error refuses.
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			return false, nil
		}
		return false, fmt.Errorf("findmnt -S: %w", err)
	}
	return false, nil
}

func hasSignatureLive(dev string) (bool, error) {
	// wipefs -n lists signatures without wiping; any tool failure = refuse.
	out, err := exec.Command("wipefs", "-n", dev).Output()
	if err != nil {
		return false, fmt.Errorf("wipefs -n: %w", err)
	}
	if strings.TrimSpace(string(out)) != "" {
		return true, nil
	}
	out, err = exec.Command("blkid", "-o", "value", "-s", "TYPE", dev).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 2 {
			// No token with TYPE — empty disk.
			return false, nil
		}
		// blkid sometimes exits 0 with empty; other non-zero = probe failure.
		if len(strings.TrimSpace(string(out))) == 0 && err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				// Exit 1 on some versions also means no match.
				if ee.ExitCode() == 1 {
					return false, nil
				}
			}
			return false, fmt.Errorf("blkid: %w", err)
		}
		return false, fmt.Errorf("blkid: %w", err)
	}
	return strings.TrimSpace(string(out)) != "", nil
}

func hasPartitionsLive(dev string) (bool, error) {
	out, err := exec.Command("lsblk", "-no", "NAME,TYPE", dev).Output()
	if err != nil {
		return false, err
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return false, fmt.Errorf("lsblk NAME,TYPE empty for %s", dev)
	}
	lines := strings.Split(trimmed, "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[len(fields)-1] == "part" {
			return true, nil
		}
	}
	base := filepath.Base(dev)
	ents, err := os.ReadDir(filepath.Join("/sys/block", base))
	if err != nil {
		// sysfs missing is OK if lsblk already answered; treat as no children.
		return false, nil
	}
	for _, e := range ents {
		name := e.Name()
		if name != base && strings.HasPrefix(name, base) {
			return true, nil
		}
	}
	return false, nil
}

func sysfsTypeLive(dev string) (string, error) {
	out, err := exec.Command("lsblk", "-no", "TYPE", dev).Output()
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "", fmt.Errorf("lsblk TYPE empty for %s", dev)
	}
	return s, nil
}

// PickDeviceIdentity selects a stable device identity.
// Device identity preference (shared with amastan-data-disk-enrol):
// 1. WWN (by-id wwn-* or lsblk WWN → "wwn-<value>")
// 2. serial (by-id ata-/scsi-/nvme-/virtio-* or lsblk SERIAL → "serial-<value>")
// 3. by-id path (any other non-partition by-id name)
// Empty sources are skipped; exhausting all refuses.
func PickDeviceIdentity(wwnByID, lsblkWWN, serialByID, lsblkSerial, otherByID string) (string, error) {
	wwnByID = strings.TrimSpace(wwnByID)
	lsblkWWN = strings.TrimSpace(lsblkWWN)
	serialByID = strings.TrimSpace(serialByID)
	lsblkSerial = strings.TrimSpace(lsblkSerial)
	otherByID = strings.TrimSpace(otherByID)
	if wwnByID != "" {
		return wwnByID, nil
	}
	if lsblkWWN != "" && lsblkWWN != "-" {
		return "wwn-" + lsblkWWN, nil
	}
	if serialByID != "" {
		return serialByID, nil
	}
	if lsblkSerial != "" && lsblkSerial != "-" {
		return "serial-" + lsblkSerial, nil
	}
	if otherByID != "" {
		return otherByID, nil
	}
	return "", fmt.Errorf("no by-id/WWN/serial identity")
}

func deviceIdentityLive(dev string) (string, error) {
	base := filepath.Base(dev)
	var wwnByID, serialByID, otherByID string
	byID := "/dev/disk/by-id"
	ents, err := os.ReadDir(byID)
	if err == nil {
		for _, e := range ents {
			name := e.Name()
			target, err := filepath.EvalSymlinks(filepath.Join(byID, name))
			if err != nil {
				continue
			}
			if filepath.Base(target) != base && target != dev {
				continue
			}
			if strings.Contains(name, "part") {
				continue
			}
			switch {
			case strings.HasPrefix(name, "wwn-"):
				if wwnByID == "" {
					wwnByID = name
				}
			case strings.HasPrefix(name, "nvme-eui."), strings.HasPrefix(name, "nvme-"),
				strings.HasPrefix(name, "ata-"), strings.HasPrefix(name, "scsi-"),
				strings.HasPrefix(name, "virtio-"):
				if serialByID == "" {
					serialByID = name
				}
			default:
				if otherByID == "" {
					otherByID = name
				}
			}
		}
	}
	var lsblkWWN, lsblkSerial string
	if out, err := exec.Command("lsblk", "-ndo", "WWN", dev).Output(); err == nil {
		lsblkWWN = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("lsblk", "-ndo", "SERIAL", dev).Output(); err == nil {
		lsblkSerial = strings.TrimSpace(string(out))
	}
	id, err := PickDeviceIdentity(wwnByID, lsblkWWN, serialByID, lsblkSerial, otherByID)
	if err != nil {
		return "", fmt.Errorf("no by-id/WWN/serial for %s: %w", dev, err)
	}
	return id, nil
}

// ApprovalPath returns the approval stamp path under an optional root prefix.
func ApprovalPath(root string) string {
	if root == "" {
		return "/" + ApprovalRelPath
	}
	return filepath.Join(root, ApprovalRelPath)
}

// ApprovalKeyPath returns the HMAC key path under an optional root prefix.
func ApprovalKeyPath(root string) string {
	if root == "" {
		return "/" + ApprovalKeyRelPath
	}
	return filepath.Join(root, ApprovalKeyRelPath)
}

// EnsureApprovalKey creates a 32-byte random key at path with mode 0600 if missing.
// The file stores lowercase hex (64 chars) so the shell can HMAC with openssl -macopt hexkey.
func EnsureApprovalKey(path string) error {
	if st, err := os.Stat(path); err == nil {
		if st.Mode().Perm() != 0o600 {
			_ = os.Chmod(path, 0o600)
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readApprovalKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	if len(s) >= 32 {
		if decoded, err := hex.DecodeString(s); err == nil && len(decoded) >= 16 {
			return decoded, nil
		}
	}
	if len(b) < 16 {
		return nil, fmt.Errorf("approval key too short")
	}
	return b, nil
}

func approvalPayload(c Candidate, ts int64, nonce string) string {
	return fmt.Sprintf("v1|%s|%s|%d|%d|%s", c.Path, c.Identity, c.SizeBytes, ts, nonce)
}

func signApproval(key []byte, payload string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// WriteApproval stamps an HMAC-authenticated, device-bound, time-limited approval.
func WriteApproval(path, keyPath string, c Candidate, now time.Time) error {
	if err := EnsureApprovalKey(keyPath); err != nil {
		return err
	}
	key, err := readApprovalKey(keyPath)
	if err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	nonceHex := hex.EncodeToString(nonce)
	ts := now.UTC().Unix()
	payload := approvalPayload(c, ts, nonceHex)
	mac := signApproval(key, payload)
	line := fmt.Sprintf("%s|%s\n", payload, mac)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(line), 0o600)
}

// VerifyApproval checks HMAC, freshness, and binding to the candidate identity.
func VerifyApproval(path, keyPath string, c Candidate, now time.Time) error {
	key, err := readApprovalKey(keyPath)
	if err != nil {
		return fmt.Errorf("data disk approval key: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("data disk not approved by amastan-priv: %w", err)
	}
	line := strings.TrimSpace(string(raw))
	parts := strings.Split(line, "|")
	if len(parts) != 7 || parts[0] != "v1" {
		return fmt.Errorf("data disk approval: invalid format")
	}
	pathField := parts[1]
	idField := parts[2]
	sizeField := parts[3]
	tsField := parts[4]
	nonce := parts[5]
	macHex := parts[6]
	ts, err := strconv.ParseInt(tsField, 10, 64)
	if err != nil {
		return fmt.Errorf("data disk approval: bad timestamp")
	}
	size, err := strconv.ParseUint(sizeField, 10, 64)
	if err != nil {
		return fmt.Errorf("data disk approval: bad size")
	}
	payload := approvalPayload(Candidate{Path: pathField, Identity: idField, SizeBytes: size}, ts, nonce)
	want := signApproval(key, payload)
	if !hmac.Equal([]byte(want), []byte(macHex)) {
		return fmt.Errorf("data disk approval: HMAC mismatch")
	}
	issued := time.Unix(ts, 0).UTC()
	if now.UTC().Sub(issued) > ApprovalMaxAge || issued.After(now.UTC().Add(time.Minute)) {
		return fmt.Errorf("data disk approval: stale or not yet valid")
	}
	if pathField != c.Path {
		return fmt.Errorf("data disk approval: path mismatch")
	}
	if idField != c.Identity {
		return fmt.Errorf("data disk approval: identity mismatch")
	}
	if size != c.SizeBytes {
		return fmt.Errorf("data disk approval: size mismatch")
	}
	return nil
}

// ConsumeApproval deletes the approval (single-use). Missing file is OK.
func ConsumeApproval(path string) error {
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ReadApproval returns the device path from a valid-looking approval line (no HMAC check).
// Deprecated for security decisions — use VerifyApproval.
func ReadApproval(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(b))
	parts := strings.Split(line, "|")
	if len(parts) >= 2 && parts[0] == "v1" {
		return parts[1], nil
	}
	// Legacy plaintext stamp (path only) — still parseable for migration messages.
	return line, nil
}
