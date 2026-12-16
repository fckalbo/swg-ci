package diskencrypt

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/blockdev"
)

// ErrRootNotEncrypted means a successful block-layer probe found no dm-crypt
// under / (TYPE=part|disk). Distinct from probe failures, which return other errors.
var ErrRootNotEncrypted = errors.New("root filesystem is not LUKS-encrypted")

// LUKSMetadata is a safe subset of cryptsetup luksDump --dump-json-metadata.
type LUKSMetadata struct {
	KeyslotCount    int
	ReencryptActive bool
	ClevisToken     bool
	Luks2Slots      int
}

// ProbeLUKS runs cryptsetup against the block device (requires root + cryptsetup on PATH).
func ProbeLUKS(device string) (LUKSMetadata, error) {
	device = strings.TrimSpace(device)
	if device == "" {
		return LUKSMetadata{}, fmt.Errorf("empty LUKS device")
	}
	out, err := exec.Command("cryptsetup", "luksDump", "--dump-json-metadata", device).Output()
	if err != nil {
		return LUKSMetadata{}, fmt.Errorf("luksDump: %w", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(out, &raw); err != nil {
		return LUKSMetadata{}, err
	}
	meta := LUKSMetadata{}
	if ks, ok := raw["keyslots"].(map[string]any); ok {
		for _, v := range ks {
			m, _ := v.(map[string]any)
			if m == nil {
				continue
			}
			switch m["type"] {
			case "luks2":
				meta.Luks2Slots++
				meta.KeyslotCount++
			case "reencrypt":
				meta.ReencryptActive = true
			}
		}
	}
	if tok, ok := raw["tokens"].(map[string]any); ok {
		for _, v := range tok {
			m, _ := v.(map[string]any)
			if m != nil && (m["type"] == "clevis" || m["type"] == "jq") {
				meta.ClevisToken = true
			}
		}
	}
	return meta, nil
}

// knownLsblkTypes are the only TYPE values RootSourceDevice accepts (W4-HW-d r6).
// Anything other than exactly one of these lines is a probe error.
var knownLsblkTypes = map[string]bool{
	"crypt": true,
	"lvm":   true,
	"part":  true,
	"disk":  true,
}

// parseLsblkType requires exactly one known TYPE line (Go and shell agree; r6 P3).
func parseLsblkType(out string) (string, error) {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		return "", fmt.Errorf("lsblk TYPE: want exactly one known line, got %d", len(lines))
	}
	typ := lines[0]
	if !knownLsblkTypes[typ] {
		return "", fmt.Errorf("lsblk TYPE: unknown type %q", typ)
	}
	return typ, nil
}

// RootSourceDevice returns the LUKS block device backing / when mounted via dm-crypt.
// Walks LVM inside LUKS: / → LV → PV (dm) → crypt → partition (W4-HW-d / W4-OS-CIS).
//
// Distinction (W4-HW-d r5/r6):
//   - success + device path: crypt layer found and resolved
//   - ErrRootNotEncrypted: successful probe showed TYPE=part|disk (no crypt)
//   - any other error: probe failed or ambiguous — callers must fail closed
//     (including non-/dev/ findmnt SOURCE such as overlay/tmpfs/nfs)
func RootSourceDevice() (string, error) {
	out, err := exec.Command("findmnt", "-n", "-o", "SOURCE", "/").Output()
	if err != nil {
		return "", fmt.Errorf("findmnt root SOURCE: %w", err)
	}
	cur := strings.TrimSpace(string(out))
	if cur == "" {
		return "", fmt.Errorf("empty root source")
	}
	if !strings.HasPrefix(cur, "/dev/") {
		return "", fmt.Errorf("root SOURCE %q is not a block device", cur)
	}

	// One row per question (-nd) and parents from sysfs: lsblk 2.39 prints every descendant without -d
	// and no PKNAME for a device-mapper node named alone (internal/blockdev; proof33 Setup failure).
	for i := 0; i < 8; i++ {
		typOut, err := blockdev.Type(cur)
		if err != nil {
			return "", fmt.Errorf("lsblk TYPE %s: %w", cur, err)
		}
		typ, err := parseLsblkType(typOut)
		if err != nil {
			return "", fmt.Errorf("lsblk TYPE %s: %w", cur, err)
		}
		switch typ {
		case "crypt":
			name := mapperName(cur)
			st, err := exec.Command("cryptsetup", "status", name).Output()
			if err != nil {
				return "", fmt.Errorf("cryptsetup status %s: %w", name, err)
			}
			for _, line := range strings.Split(string(st), "\n") {
				if strings.Contains(line, "device:") {
					fields := strings.Fields(line)
					if len(fields) >= 2 {
						return fields[1], nil
					}
				}
			}
			return "", fmt.Errorf("cannot resolve LUKS device for %s", cur)
		case "lvm":
			pk, err := blockdev.Parent(cur)
			if err != nil {
				return "", fmt.Errorf("LVM parent for %s: %w", cur, err)
			}
			cur = "/dev/" + pk
			continue
		case "part", "disk":
			// Successful probe: no crypt layer under root.
			return "", ErrRootNotEncrypted
		default:
			// Unreachable: parseLsblkType only returns known types.
			return "", fmt.Errorf("cannot resolve LUKS device for %s (type %s)", cur, typ)
		}
	}
	return "", fmt.Errorf("cannot resolve LUKS device for root")
}

func mapperName(dev string) string {
	if strings.HasPrefix(dev, "/dev/mapper/") {
		return strings.TrimPrefix(dev, "/dev/mapper/")
	}
	name, err := blockdev.Name(dev)
	if err != nil {
		return strings.TrimPrefix(dev, "/dev/")
	}
	return name
}
