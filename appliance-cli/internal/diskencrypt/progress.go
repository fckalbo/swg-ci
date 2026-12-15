package diskencrypt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReencryptProgress is measured LUKS re-encryption progress (W4-HW-d).
// Percent is set only when Measured is true — never a time-based guess.
type ReencryptProgress struct {
	Measured   bool
	BytesDone  uint64
	BytesTotal uint64
	Percent    float64
}

type progressJSON struct {
	Type            string   `json:"type"`
	DeviceBytes     *uint64  `json:"device_bytes"`
	DeviceSize      *uint64  `json:"device_size"`
	PercentComplete *float64 `json:"percent_complete"`
	Percent         *float64 `json:"percent"`
}

// ParseReencryptProgressJSON parses one cryptsetup --progress-json line.
func ParseReencryptProgressJSON(line string) (ReencryptProgress, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return ReencryptProgress{}, nil
	}
	var raw progressJSON
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return ReencryptProgress{}, err
	}
	if raw.Type != "" && raw.Type != "progress" {
		return ReencryptProgress{}, nil
	}
	out := ReencryptProgress{}
	if raw.DeviceBytes != nil {
		out.BytesDone = *raw.DeviceBytes
	}
	if raw.DeviceSize != nil {
		out.BytesTotal = *raw.DeviceSize
	}
	switch {
	case raw.PercentComplete != nil:
		out.Percent = *raw.PercentComplete
		out.Measured = true
	case raw.Percent != nil:
		out.Percent = *raw.Percent
		out.Measured = true
	case out.BytesTotal > 0 && raw.DeviceBytes != nil:
		out.Percent = 100.0 * float64(out.BytesDone) / float64(out.BytesTotal)
		out.Measured = true
	}
	return out, nil
}

// ProgressFileRel is the measured cryptsetup --progress-json status path (W4-HW-d).
const ProgressFileRel = "run/amastan/reencrypt-progress.json"

// ProgressPath returns the progress file under an optional root (empty = live host).
func ProgressPath(root string) string {
	if root == "" {
		return "/" + ProgressFileRel
	}
	return filepath.Join(root, ProgressFileRel)
}

// LoadReencryptProgress reads the measured progress file under root (empty root = /).
// Never invents a time-based percent — Measured is set only from the JSON file.
func LoadReencryptProgress(root string) (ReencryptProgress, error) {
	data, err := os.ReadFile(ProgressPath(root))
	if err != nil {
		if os.IsNotExist(err) {
			return ReencryptProgress{}, nil
		}
		return ReencryptProgress{}, err
	}
	line := strings.TrimSpace(string(data))
	if line == "" {
		return ReencryptProgress{}, nil
	}
	// File may contain one or more JSON lines; use the last non-empty.
	lines := strings.Split(line, "\n")
	var last string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			last = l
		}
	}
	return ParseReencryptProgressJSON(last)
}

// PlainLine is the console / Setup progress text (Long-task style: measured % only).
func (p ReencryptProgress) PlainLine() string {
	if !p.Measured {
		return "disk encryption: re-encryption in progress (measuring…)"
	}
	if p.BytesTotal > 0 {
		return fmt.Sprintf("disk encryption: %d / %d bytes (%.0f%%)", p.BytesDone, p.BytesTotal, p.Percent)
	}
	return fmt.Sprintf("disk encryption: %.0f%% complete", p.Percent)
}
