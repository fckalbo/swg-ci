package diskusage

import (
	"os"
	"path/filepath"
)

// Alert thresholds (W4-HW-d).
const (
	WarnPercent = 80
	CritPercent = 90
)

// Category paths under an optional root prefix (empty = live host).
var categoryRels = map[string][]string{
	"logs":     {"var/log", "var/lib/amastan/logs"},
	"activity": {"var/lib/amastan/activity", "var/lib/amastan/mongo"},
	"evidence": {"var/lib/amastan/evidence", "var/lib/amastan/dlp"},
	"backups":  {"var/lib/amastan/backup", "var/lib/amastan/backups"},
	"images":   {"var/lib/docker", "var/lib/amastan/images"},
}

// Report is the Health disk-usage breakdown.
type Report struct {
	TotalBytes int64            `json:"total_bytes"`
	UsedBytes  int64            `json:"used_bytes"`
	ByCategory map[string]int64 `json:"by_category"`
	Alert      string           `json:"alert,omitempty"` // warn | crit | empty
}

// Collect walks known category paths. root="" uses the live filesystem.
// totalBytes comes from the caller (statfs); usedBytes is the sum of categories
// when total is unknown, otherwise min(sum, total).
func Collect(root string, totalBytes int64) Report {
	by := make(map[string]int64, len(categoryRels))
	var sum int64
	for name, rels := range categoryRels {
		var c int64
		for _, rel := range rels {
			c += dirSize(joinRoot(root, rel))
		}
		by[name] = c
		sum += c
	}
	used := sum
	if totalBytes > 0 && used > totalBytes {
		used = totalBytes
	}
	rep := Report{TotalBytes: totalBytes, UsedBytes: used, ByCategory: by}
	rep.Alert = alertLevel(rep.UsedPercent())
	return rep
}

func (r Report) UsedPercent() int {
	if r.TotalBytes <= 0 {
		return 0
	}
	return int((r.UsedBytes * 100) / r.TotalBytes)
}

func alertLevel(p int) string {
	switch {
	case p >= CritPercent:
		return "crit"
	case p >= WarnPercent:
		return "warn"
	default:
		return ""
	}
}

func joinRoot(root, rel string) string {
	if root == "" {
		return "/" + rel
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

func dirSize(path string) int64 {
	var total int64
	_ = filepath.Walk(path, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}
