package tasks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteHostRecordAtomicMode0640(t *testing.T) {
	dir := t.TempDir()
	rec := Record{
		ID:         "t-hostw1",
		Kind:       "setup.apply",
		State:      StateRunning,
		StartedBy:  "appliance",
		Source:     "host",
		Visibility: []string{"admin", "superadmin", "auditor"},
		Title:      I18n{Key: "task.title.setupApply"},
	}
	path, err := WriteHostRecord(dir, rec)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "t-hostw1.json" {
		t.Fatalf("path=%s", path)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Fatalf("mode=%o want 0640", st.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["id"] != "t-hostw1" || got["source"] != "host" {
		t.Fatalf("got=%v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("entries=%v", entries)
	}
}
