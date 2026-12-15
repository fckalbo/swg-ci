package tasks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteHostRecordRejectsUnsafeIDs(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(filepath.Dir(dir), "outside-should-not-exist.json")
	_ = os.Remove(outside)

	cases := []struct {
		name string
		id   string
	}{
		{"dotdot", "../x"},
		{"nested", "a/b"},
		{"absolute", "/tmp/abs"},
		{"empty", ""},
		{"dotdot_only", ".."},
		{"windows_sep", `a\b`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := WriteHostRecord(dir, Record{
				ID:        tc.id,
				Kind:      "setup.apply",
				State:     StateRunning,
				StartedBy: "appliance",
				Source:    "host",
				Title:     I18n{Key: "task.title.setupApply"},
			})
			if err == nil {
				t.Fatalf("expected error for id %q", tc.id)
			}
		})
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("unsafe ids must not write files, got %v", entries)
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatalf("path escape wrote outside tasks dir: %s", outside)
	}
}

func TestWriteHostRecordAcceptsSafeIDUnderDir(t *testing.T) {
	dir := t.TempDir()
	path, err := WriteHostRecord(dir, Record{
		ID:        "t-safe.1_ok",
		Kind:      "setup.apply",
		State:     StateRunning,
		StartedBy: "appliance",
		Source:    "host",
		Title:     I18n{Key: "task.title.setupApply"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	cleanPath, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cleanPath, cleanDir+string(os.PathSeparator)) {
		t.Fatalf("path %q escaped dir %q", cleanPath, cleanDir)
	}
	if filepath.Base(path) != "t-safe.1_ok.json" {
		t.Fatalf("path=%s", path)
	}
}
