package diskusage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, root, rel string, n int) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, n), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeDisks gives each listed mount its own device and block counts; other paths share the root's.
func fakeDisks(t *testing.T, root string, disks map[string]FsStat) {
	t.Helper()
	oldStat, oldDev := Statfs, deviceOf
	t.Cleanup(func() { Statfs, deviceOf = oldStat, oldDev })
	devs := map[string]uint64{}
	i := uint64(1)
	for _, vm := range volumeMounts {
		if _, ok := disks[vm.mount]; ok {
			devs[joinRoot(root, vm.mount)] = i
			i++
		}
	}
	byPath := map[string]FsStat{}
	for m, st := range disks {
		byPath[joinRoot(root, m)] = st
	}
	deviceOf = func(p string) (uint64, bool) {
		if _, err := os.Stat(p); err != nil {
			return 0, false
		}
		if d, ok := devs[p]; ok {
			return d, true
		}
		return devs[joinRoot(root, "/")], true
	}
	Statfs = func(p string) (FsStat, error) { return byPath[p], nil }
}

// Ported from sidecar/tests/test_disk_usage_w4hwd.py (same sizes), on the appliance's real paths:
// Docker named volumes and the containerd image store, which the old category list missed.
func TestCategoriesOnApplianceVolumes(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/log/a", 40)
	write(t, root, "var/lib/docker/volumes/swg-project_mongodb_data/_data/b", 20)
	write(t, root, "var/lib/docker/volumes/swg-project_minio_data/_data/c", 10)
	write(t, root, "var/lib/docker/volumes/swg-project_backup_data/_data/d", 10)
	write(t, root, "var/lib/containerd/io.containerd.content.v1.content/blobs/e", 5)
	by := Categories(root)
	want := map[string]int64{"logs": 40, "activity": 20, "evidence": 10, "backups": 10, "images": 5}
	var sum int64
	for k, v := range want {
		if by[k] != v {
			t.Fatalf("%s=%d want %d (all %+v)", k, by[k], v, by)
		}
		sum += by[k]
	}
	if sum != 85 || len(by) != len(want) {
		t.Fatalf("sum=%d categories=%+v", sum, by)
	}
}

func TestImagesCountContainerdStoreAndNothingTwice(t *testing.T) {
	root := t.TempDir()
	// The store on the Docker volume (W4 exit) and the default path of an older layout.
	write(t, root, "var/lib/docker/containerd-store/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/x", 200)
	write(t, root, "var/lib/containerd/io.containerd.content.v1.content/blobs/sha256/y", 100)
	write(t, root, "var/lib/docker/image/overlay2/repositories.json", 7)
	write(t, root, "var/lib/docker/containers/abc/abc-json.log", 11)
	write(t, root, "var/lib/docker/volumes/swg-project_mongodb_data/_data/wt", 13)
	write(t, root, "var/lib/docker/volumes/swg-project_loki-data/_data/chunk", 17)
	write(t, root, "var/lib/docker/volumes/other_unrelated/_data/z", 1000) // not a product category
	by := Categories(root)
	if by["images"] != 307 {
		t.Fatalf("images=%d want 307 (containerd + docker image)", by["images"])
	}
	if by["logs"] != 28 || by["activity"] != 13 {
		t.Fatalf("logs=%d activity=%d", by["logs"], by["activity"])
	}
	var sum int64
	for _, v := range by {
		sum += v
	}
	if sum != 348 {
		t.Fatalf("sum=%d want 348: a path was counted twice or an unrelated volume was counted", sum)
	}
}

func TestSymlinkNotFollowed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "outside/big", 5000)
	if err := os.MkdirAll(filepath.Join(root, "var/log"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "outside"), filepath.Join(root, "var/log/link")); err != nil {
		t.Fatal(err)
	}
	if got := Categories(root)["logs"]; got != 0 {
		t.Fatalf("logs=%d: walk followed a symlink", got)
	}
}

// Ported from sidecar/tests/test_disk_usage_statvfs_w4hwd_r2.py: alerts come from the filesystem,
// never from the category sum.
func TestAlertUsesFilesystemNotCategorySum(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/log/a", 10)
	fakeDisks(t, root, map[string]FsStat{"/": {Blocks: 1000, Bfree: 100, Bavail: 100, Bsize: 1024}})
	r := Collect(root, time.Unix(0, 0))
	total, used := int64(1000*1024), int64(900*1024)
	if r.TotalBytes != total || r.UsedBytes != used {
		t.Fatalf("total=%d used=%d", r.TotalBytes, r.UsedBytes)
	}
	if r.UsedPercent != 90 || r.Alert != "crit" || r.AlertVolume != "/" {
		t.Fatalf("percent=%d alert=%q volume=%q", r.UsedPercent, r.Alert, r.AlertVolume)
	}
	if r.ByCategory["logs"] != 10 || r.ByCategory["logs"] == r.UsedBytes {
		t.Fatalf("categories must stay a breakdown: %+v", r.ByCategory)
	}
	if r.Source != "host" {
		t.Fatalf("source=%q", r.Source)
	}
}

// The fullest volume decides the alert; each LV is listed once.
func TestFullestVolumeDecidesAndMountsDeduplicate(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"var/log/audit", "var/lib/docker", "var/lib/amastan/data"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fakeDisks(t, root, map[string]FsStat{
		"/":               {Blocks: 100, Bfree: 70, Bavail: 65, Bsize: 4096},
		"/var":            {Blocks: 100, Bfree: 15, Bavail: 10, Bsize: 4096}, // 85/95 -> 90%: crit
		"/var/lib/docker": {Blocks: 100, Bfree: 50, Bavail: 50, Bsize: 4096},
	})
	r := Collect(root, time.Unix(0, 0))
	names := []string{}
	for _, v := range r.Volumes {
		names = append(names, v.Name)
	}
	// var/log, var/log/audit and the (not enrolled) data dir share the root device here.
	if len(r.Volumes) != 3 || names[0] != "root" || names[1] != "var" || names[2] != "docker" {
		t.Fatalf("volumes=%v", names)
	}
	if r.Volumes[1].UsedPercent != 90 || r.Volumes[1].Alert != "crit" {
		t.Fatalf("var: %+v", r.Volumes[1])
	}
	if r.Alert != "crit" || r.AlertVolume != "/var" || r.UsedPercent != 90 {
		t.Fatalf("alert=%q volume=%q percent=%d", r.Alert, r.AlertVolume, r.UsedPercent)
	}
	if r.Volumes[0].Alert != "" || r.Volumes[2].Alert != "" {
		t.Fatalf("only /var is over a threshold: %+v", r.Volumes)
	}
}

func TestReservedBlocksCountAsFull(t *testing.T) {
	// 80% of the size used, but 5% is reserved for root: df shows 85% and so do we.
	if p := usedPercent(80, 15); p != 85 {
		t.Fatalf("percent=%d want 85", p)
	}
	if p := usedPercent(0, 0); p != 0 {
		t.Fatalf("empty fs percent=%d", p)
	}
}

func TestNothingMeasuredIsUnknownNotHealthy(t *testing.T) {
	root := t.TempDir()
	old := Statfs
	t.Cleanup(func() { Statfs = old })
	Statfs = func(string) (FsStat, error) { return FsStat{}, os.ErrPermission }
	r := Collect(root, time.Unix(0, 0))
	if r.Alert != "unknown" || len(r.Volumes) != 0 || r.UsedPercent != 0 {
		t.Fatalf("alert=%q volumes=%d", r.Alert, len(r.Volumes))
	}
}

// Ported from tests/productization/image/test_w4hwd_journals_note_r3.py.
func TestDataDiskMissingNotesJournalsOnRootDisk(t *testing.T) {
	root := t.TempDir()
	write(t, root, DataDiskMissingMarker, 1)
	r := Collect(root, time.Unix(0, 0))
	if !r.DataDiskMissing || r.DataDiskMessage != "data disk missing" {
		t.Fatalf("missing=%v message=%q", r.DataDiskMissing, r.DataDiskMessage)
	}
	if r.JournalsNote != "system journals stay on the root disk" {
		t.Fatalf("journals note=%q", r.JournalsNote)
	}
	root2 := t.TempDir()
	if r2 := Collect(root2, time.Unix(0, 0)); r2.DataDiskMissing || r2.JournalsNote != "" {
		t.Fatalf("no marker must mean no banner: %+v", r2)
	}
}

func TestThresholds(t *testing.T) {
	if WarnPercent != 80 || CritPercent != 90 {
		t.Fatalf("thresholds %d/%d", WarnPercent, CritPercent)
	}
	if alertLevel(79) != "" || alertLevel(80) != "warn" || alertLevel(89) != "warn" || alertLevel(90) != "crit" {
		t.Fatal("alert levels")
	}
}

func TestCollectorWalksInBackgroundAndKeepsVolumesLive(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/log/a", 10)
	now := time.Unix(1000, 0)
	c := &Collector{Root: root, MaxAge: 5 * time.Minute, Now: func() time.Time { return now }}
	fakeDisks(t, root, map[string]FsStat{"/": {Blocks: 100, Bfree: 50, Bavail: 50, Bsize: 1}})
	r := c.Report() // no walk yet: answers at once, categories pending, volumes measured
	if !r.CategoriesPending || r.UsedPercent != 50 || r.CategoriesAt != "" {
		t.Fatalf("first: pending=%v percent=%d at=%q", r.CategoriesPending, r.UsedPercent, r.CategoriesAt)
	}
	waitWalk(t, c)
	if r := c.Report(); r.CategoriesPending || r.ByCategory["logs"] != 10 {
		t.Fatalf("after walk: pending=%v logs=%d", r.CategoriesPending, r.ByCategory["logs"])
	}
	write(t, root, "var/log/b", 5)
	fakeDisks(t, root, map[string]FsStat{"/": {Blocks: 100, Bfree: 5, Bavail: 5, Bsize: 1}})
	now = now.Add(time.Minute)
	r = c.Report()
	if r.ByCategory["logs"] != 10 {
		t.Fatalf("categories re-walked inside MaxAge: %d", r.ByCategory["logs"])
	}
	if r.UsedPercent != 95 || r.Alert != "crit" {
		t.Fatalf("volumes must be live: percent=%d alert=%q", r.UsedPercent, r.Alert)
	}
	now = now.Add(5 * time.Minute)
	if r := c.Report(); r.ByCategory["logs"] != 10 {
		t.Fatalf("stale report must answer with the last walk while the new one runs: %d", r.ByCategory["logs"])
	}
	waitWalk(t, c)
	if r := c.Report(); r.ByCategory["logs"] != 15 {
		t.Fatalf("categories not refreshed after MaxAge: %d", r.ByCategory["logs"])
	}
}

func waitWalk(t *testing.T, c *Collector) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		c.mu.Lock()
		done := !c.walking && c.cats != nil
		c.mu.Unlock()
		if done {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("background walk did not finish")
		}
		time.Sleep(2 * time.Millisecond)
	}
}
