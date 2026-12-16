package update

// Review P3 (PR #276): backup freshness must not rest on mtime alone. An old backup uploaded through
// the Admin UI (POST /api/backup/upload) gets a fresh mtime but keeps its own created_at.

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeBackup writes body gzip-compressed at path with the given mtime.
func writeBackup(t *testing.T, path, body string, mtime time.Time) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writeProbeFile(t, path, buf.String(), 0o600)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func isoPy(ts time.Time) string { return ts.UTC().Format("2006-01-02T15:04:05.000000+00:00") }

func TestBackupFreshnessUsesCreatedAt(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	name := func(i string) string { return "swg-backup-20261215T1200" + i + "Z-admin.json.gz" }
	type file struct {
		name, body string
		mtime      time.Time
	}
	for _, tc := range []struct {
		desc   string
		files  []file
		wantOK bool
		want   time.Time
	}{
		{"uploaded_old_backup_is_old", []file{
			{name("00"), `{"version":1,"created_at":"` + isoPy(now.Add(-72*time.Hour)) + `","redis_policies":{}}`, now},
		}, true, now.Add(-72 * time.Hour)},
		{"fresh_backup_is_fresh", []file{
			{name("01"), `{"version":1,"created_at":"` + isoPy(now.Add(-2*time.Minute)) + `","redis_policies":{"a":[1,2]}}`, now.Add(-time.Minute)},
		}, true, now.Add(-2 * time.Minute)},
		{"future_created_at_capped_by_mtime", []file{
			{name("02"), `{"created_at":"` + isoPy(now.Add(time.Hour)) + `"}`, now.Add(-3 * time.Minute)},
		}, true, now.Add(-3 * time.Minute)},
		{"recent_without_created_at_not_counted", []file{
			{name("03"), `{"version":1}`, now},
		}, false, time.Time{}},
		{"naive_created_at_not_counted", []file{
			{name("04"), `{"created_at":"` + now.UTC().Format("2006-01-02T15:04:05") + `"}`, now},
		}, false, time.Time{}},
		{"duplicate_created_at_not_counted", []file{
			{name("05"), `{"created_at":"` + isoPy(now) + `","created_at":"` + isoPy(now.Add(-72*time.Hour)) + `"}`, now},
		}, false, time.Time{}},
		{"recent_corrupt_falls_back_to_older_good", []file{
			{name("06"), `not json`, now},
			{name("07"), `{"created_at":"` + isoPy(now.Add(-10*time.Minute)) + `"}`, now.Add(-10 * time.Minute)},
		}, true, now.Add(-10 * time.Minute)},
		{"old_file_counts_at_its_mtime", []file{
			{name("08"), `unreadable`, now.Add(-48 * time.Hour)},
		}, true, now.Add(-48 * time.Hour)},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			root := probeRoot(t)
			writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest, "SWG_LAYOUT=lite")
			vol := t.TempDir()
			for _, f := range tc.files {
				writeBackup(t, filepath.Join(vol, f.name), f.body, f.mtime)
			}
			fakeDocker(t, vol, 0)
			at, ok, err := DefaultDeps().LatestBackupAt()
			if err != nil || ok != tc.wantOK {
				t.Fatalf("ok=%v err=%v, want ok=%v", ok, err, tc.wantOK)
			}
			if ok && !at.Equal(tc.want) {
				t.Fatalf("backup time %v, want %v", at, tc.want)
			}
		})
	}
}
