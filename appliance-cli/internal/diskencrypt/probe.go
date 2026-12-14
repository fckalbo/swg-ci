package diskencrypt

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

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

// RootSourceDevice returns the LUKS block device backing / when mounted via dm-crypt.
func RootSourceDevice() (string, error) {
	out, err := exec.Command("findmnt", "-n", "-o", "SOURCE", "/").Output()
	if err != nil {
		return "", err
	}
	src := strings.TrimSpace(string(out))
	if !strings.HasPrefix(src, "/dev/mapper/") {
		return src, nil
	}
	mapper := strings.TrimPrefix(src, "/dev/mapper/")
	st, err := exec.Command("cryptsetup", "status", mapper).Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(st), "\n") {
		if strings.Contains(line, "device:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[1], nil
			}
		}
	}
	return "", fmt.Errorf("cannot resolve LUKS device for %s", src)
}
