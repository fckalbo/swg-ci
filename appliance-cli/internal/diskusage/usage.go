// Package diskusage measures the appliance's own disks for System › Health (W4-HW-d).
//
// It runs in the host agent (root, on the host), never in a container: the sidecar's
// filesystem is its container overlay, so a statvfs there measures the Docker volume
// and a walk there finds the container's own files, not the appliance's.
package diskusage

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

// Alert thresholds (W4-HW-d).
const (
	WarnPercent = 80
	CritPercent = 90
)

// DataDiskMissingMarker is written by amastan-data-disk-boot when an enrolled data disk is absent.
const DataDiskMissingMarker = "run/amastan/data-disk-missing"

// Volume is one filesystem the appliance writes to. Mounts sharing a device are reported once,
// under the first name in volumeMounts.
type Volume struct {
	Name        string `json:"name"`
	Mount       string `json:"mount"`
	TotalBytes  int64  `json:"total_bytes"`
	UsedBytes   int64  `json:"used_bytes"`
	AvailBytes  int64  `json:"avail_bytes"`
	UsedPercent int    `json:"used_percent"`
	Alert       string `json:"alert,omitempty"` // warn | crit | empty
}

// volumeMounts are the LVs of the HW-d layout (plus the optional data disk) that fill up in use.
var volumeMounts = []struct{ name, mount string }{
	{"root", "/"},
	{"var", "/var"},
	{"var_log", "/var/log"},
	{"var_log_audit", "/var/log/audit"},
	{"docker", "/var/lib/docker"},
	{"data", "/var/lib/amastan/data"},
}

// Category paths relative to the root. A "*_<name>" segment matches a Docker named volume of any
// compose project (the appliance's is swg-project). Paths never nest across categories, so
// nothing is counted twice. The image store is containerd's (Docker 29 containerd snapshotter):
// /var/lib/docker/containerd-store on the Docker volume (00-install-docker.sh), or the default
// /var/lib/containerd on an older layout, plus the classic overlay2/image dirs.
var categoryRels = map[string][]string{
	"logs": {
		"var/log", "var/lib/docker/containers", "var/lib/docker/volumes/*_loki-data",
		"var/lib/amastan/logs", "var/lib/amastan/data/logs",
	},
	"activity": {
		"var/lib/docker/volumes/*_mongodb_data",
		"var/lib/amastan/activity", "var/lib/amastan/mongo", "var/lib/amastan/data/activity",
	},
	"evidence": {
		"var/lib/docker/volumes/*_minio_data", "var/lib/docker/volumes/*_audit_bundles",
		"var/lib/docker/volumes/*_report_artifacts",
		"var/lib/amastan/evidence", "var/lib/amastan/dlp", "var/lib/amastan/data/evidence",
	},
	"backups": {
		"var/lib/docker/volumes/*_backup_data",
		"var/lib/amastan/backup", "var/lib/amastan/backups", "var/lib/amastan/data/backups",
	},
	"images": {
		"var/lib/docker/containerd-store", "var/lib/containerd",
		"var/lib/docker/image", "var/lib/docker/overlay2",
		"var/lib/amastan/images",
	},
}

// Report is the Health disk-usage answer. The top-level total/used/percent/alert are those of
// the fullest volume (the one that decides the alert); categories are a breakdown only.
type Report struct {
	Source       string           `json:"source"` // always "host"
	MeasuredAt   string           `json:"measured_at"`
	Volumes      []Volume         `json:"volumes"`
	TotalBytes   int64            `json:"total_bytes"`
	UsedBytes    int64            `json:"used_bytes"`
	UsedPercent  int              `json:"used_percent"`
	Alert        string           `json:"alert"` // warn | crit | unknown | empty
	AlertVolume  string           `json:"alert_volume,omitempty"`
	WarnPercent  int              `json:"warn_percent"`
	CritPercent  int              `json:"crit_percent"`
	ByCategory   map[string]int64 `json:"by_category"`
	CategoriesAt string           `json:"categories_measured_at,omitempty"`
	// CategoriesPending: the first walk after the agent started has not finished yet.
	CategoriesPending bool   `json:"categories_pending,omitempty"`
	DataDiskMissing   bool   `json:"data_disk_missing,omitempty"`
	DataDiskMessage   string `json:"data_disk_message,omitempty"`
	JournalsNote      string `json:"data_disk_journals_note,omitempty"`
}

// FsStat is what Collect needs from statfs.
type FsStat struct {
	Blocks, Bfree, Bavail, Bsize int64
}

// Statfs reads a filesystem's block counts. Replaced in tests.
var Statfs = func(path string) (FsStat, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return FsStat{}, err
	}
	return FsStat{Blocks: int64(st.Blocks), Bfree: int64(st.Bfree), Bavail: int64(st.Bavail), Bsize: int64(st.Bsize)}, nil
}

// deviceOf identifies the filesystem holding path (for de-duplication). Replaced in tests.
var deviceOf = func(path string) (uint64, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true //nolint:unconvert // Dev is not uint64 on every arch
}

// Collect measures the volumes (statfs) and the category breakdown (walk).
// root="" is the live host; tests pass a temp dir.
func Collect(root string, now time.Time) Report {
	return build(root, now, Categories(root), now)
}

func build(root string, now time.Time, cats map[string]int64, catsAt time.Time) Report {
	rep := Report{
		Source:       "host",
		MeasuredAt:   now.UTC().Format(time.RFC3339),
		Volumes:      Volumes(root),
		WarnPercent:  WarnPercent,
		CritPercent:  CritPercent,
		ByCategory:   cats,
		CategoriesAt: catsAt.UTC().Format(time.RFC3339),
	}
	applyFullest(&rep)
	if _, err := os.Stat(joinRoot(root, DataDiskMissingMarker)); err == nil {
		rep.DataDiskMissing = true
		rep.DataDiskMessage = "data disk missing"
		// Honest: systemd journals and host /var/log stay on the root disk LVs.
		rep.JournalsNote = "system journals stay on the root disk"
	}
	return rep
}

// Collector re-reads the volumes (cheap statfs) on every call. The category walk reads every
// file under the image store and the Docker volumes, so it runs in the background at most once
// per MaxAge and Report answers at once with the last walk (the socket's write timeout is 30 s).
type Collector struct {
	Root   string
	MaxAge time.Duration
	Now    func() time.Time

	mu      sync.Mutex
	cats    map[string]int64
	catsAt  time.Time
	walking bool
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Refresh walks the categories now (the agent calls it once at start; tests call it directly).
func (c *Collector) Refresh() {
	cats := Categories(c.Root)
	c.mu.Lock()
	c.cats, c.catsAt, c.walking = cats, c.now(), false
	c.mu.Unlock()
}

// Report returns live volumes and the last category walk, starting a new walk when it is stale.
func (c *Collector) Report() Report {
	now := c.now()
	c.mu.Lock()
	stale := c.cats == nil || now.Sub(c.catsAt) >= c.MaxAge || now.Before(c.catsAt)
	if stale && !c.walking {
		c.walking = true
		go c.Refresh()
	}
	cats := make(map[string]int64, len(c.cats))
	for k, v := range c.cats {
		cats[k] = v
	}
	catsAt, pending := c.catsAt, c.cats == nil
	c.mu.Unlock()
	rep := build(c.Root, now, cats, catsAt)
	if pending {
		rep.CategoriesAt = ""
		rep.CategoriesPending = true
	}
	return rep
}

// Volumes returns one entry per distinct filesystem among volumeMounts that exists.
func Volumes(root string) []Volume {
	seen := map[uint64]bool{}
	out := []Volume{}
	for _, vm := range volumeMounts {
		p := joinRoot(root, vm.mount)
		dev, ok := deviceOf(p)
		if !ok || seen[dev] {
			continue
		}
		st, err := Statfs(p)
		if err != nil || st.Blocks <= 0 || st.Bsize <= 0 {
			continue
		}
		seen[dev] = true
		total := st.Blocks * st.Bsize
		used := (st.Blocks - st.Bfree) * st.Bsize
		avail := st.Bavail * st.Bsize
		v := Volume{Name: vm.name, Mount: vm.mount, TotalBytes: total, UsedBytes: used, AvailBytes: avail}
		v.UsedPercent = usedPercent(used, avail)
		v.Alert = alertLevel(v.UsedPercent)
		out = append(out, v)
	}
	return out
}

// usedPercent follows df: used / (used + available), rounded up, so blocks reserved for root
// count as full (services stop getting space on ext4 before 100% of the size).
func usedPercent(used, avail int64) int {
	den := used + avail
	if den <= 0 {
		return 0
	}
	return int((used*100 + den - 1) / den)
}

func applyFullest(rep *Report) {
	best := -1
	for i, v := range rep.Volumes {
		if best < 0 || v.UsedPercent > rep.Volumes[best].UsedPercent {
			best = i
		}
	}
	if best < 0 {
		// No volume could be measured: never report a healthy 0%.
		rep.Alert = "unknown"
		return
	}
	v := rep.Volumes[best]
	rep.TotalBytes, rep.UsedBytes, rep.UsedPercent, rep.Alert = v.TotalBytes, v.UsedBytes, v.UsedPercent, v.Alert
	if v.Alert != "" {
		rep.AlertVolume = v.Mount
	}
}

// Categories walks the category paths and returns bytes per category (apparent file sizes).
func Categories(root string) map[string]int64 {
	names := make([]string, 0, len(categoryRels))
	for n := range categoryRels {
		names = append(names, n)
	}
	sort.Strings(names)
	by := make(map[string]int64, len(names))
	for _, name := range names {
		var c int64
		for _, rel := range categoryRels[name] {
			for _, p := range expand(joinRoot(root, rel)) {
				c += dirSize(p)
			}
		}
		by[name] = c
	}
	return by
}

func expand(p string) []string {
	m, err := filepath.Glob(p)
	if err != nil {
		return nil
	}
	return m // a path without wildcards comes back as itself when it exists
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
		return filepath.Join("/", filepath.FromSlash(rel))
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

// dirSize sums regular files under path without following symlinks.
func dirSize(path string) int64 {
	var total int64
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type().IsRegular() {
			if info, ierr := d.Info(); ierr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}
