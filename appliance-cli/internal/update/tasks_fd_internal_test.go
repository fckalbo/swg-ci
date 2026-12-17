package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"golang.org/x/sys/unix"
)

// grok review P3: after the tasks directory is opened, the record is created, set up and renamed
// through that fd. A directory swapped for a link between the open and the write cannot redirect
// it: the record lands in the directory that was opened and nothing is written through the link.
func TestTaskRecordIsWrittenThroughTheOpenedDirectory(t *testing.T) {
	base := t.TempDir()
	marker := filepath.Join(base, "marker")
	if err := os.WriteFile(marker, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	tasks := filepath.Join(base, "tasks")
	t.Setenv("AMASTAN_TASKS_DIR", tasks)

	fd, err := openTasksDir()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	// Swap the directory for a link to somewhere else.
	moved := filepath.Join(base, "tasks.opened")
	outside := t.TempDir()
	if err := os.Rename(tasks, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, tasks); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAt(fd, "t-abc123.json", []byte(`{"id":"t-abc123"}`), 0o640, SidecarGID); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("written through the link: %v", ents)
	}
	ents, err := os.ReadDir(moved)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "t-abc123.json" {
		t.Fatalf("opened directory holds %v, want only t-abc123.json (no temp file left)", ents)
	}
	fi, err := os.Lstat(filepath.Join(moved, "t-abc123.json"))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Fatalf("record %v %v, want a 0640 regular file", fi, err)
	}
	// A name that is not one path component is refused before anything is created.
	for _, bad := range []string{"../escape.json", "a/b.json", "", ".."} {
		if err := writeFileAt(fd, bad, []byte("x"), 0o640, SidecarGID); err == nil {
			t.Fatalf("name %q accepted", bad)
		}
	}
	// A write that cannot finish leaves no temp file: the target name is a directory.
	if err := os.Mkdir(filepath.Join(moved, "t-dir.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAt(fd, "t-dir.json", []byte("x"), 0o640, SidecarGID); err == nil {
		t.Fatal("rename over a directory must fail")
	}
	ents, _ = os.ReadDir(moved)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("temp file left: %s", e.Name())
		}
	}
}
