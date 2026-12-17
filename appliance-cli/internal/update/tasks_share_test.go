package update_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// sidecarGID is the sidecar containers' group (docker-compose.yml sidecar-a user "10005:10005").
const sidecarGID = 10005

// W4-U r3 follow-up 1: sidecar-a (uid/gid 10005) reads the host task records through a read-only
// /var/lib/amastan/tasks mount for the Tasks place. amastan-priv writes them as root, so the
// directory must be 0750 and the records 0640, both group 10005: readable by the sidecar group,
// not by other host users. The group part needs root (production: amastan-priv); run it with
// `unshare --map-auto --map-root-user go test -run TestTaskRecordsAreSharedWithTheSidecarGroup`.
func TestTaskRecordsAreSharedWithTheSidecarGroup(t *testing.T) {
	testRoot(t)
	// Docker creates a missing bind-mount source as root:root 0755 before any update ran.
	if err := os.Chmod(update.TasksDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	task := update.NewUpdateTask("cli", 1, 10)
	if err := update.WriteTask(task); err != nil {
		t.Fatal(err)
	}
	dir := update.TasksDir()
	rec := filepath.Join(dir, task.ID+".json")

	dfi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !dfi.IsDir() || dfi.Mode().Perm() != 0o750 {
		t.Fatalf("tasks dir mode %v, want 0750 directory", dfi.Mode())
	}
	ffi, err := os.Lstat(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !ffi.Mode().IsRegular() || ffi.Mode().Perm() != 0o640 {
		t.Fatalf("task record mode %v, want 0640 regular file", ffi.Mode())
	}

	t.Run("group is the sidecar's when written as root", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root (amastan-priv); run under unshare --map-auto --map-root-user")
		}
		for _, p := range []string{dir, rec} {
			fi, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			st := fi.Sys().(*syscall.Stat_t)
			if st.Uid != 0 || st.Gid != sidecarGID {
				t.Fatalf("%s owner %d:%d, want 0:%d", p, st.Uid, st.Gid, sidecarGID)
			}
		}
	})
}

// A symlink planted at the tasks directory is refused, never written through.
func TestTaskRecordsRefuseSymlinkedTasksDir(t *testing.T) {
	testRoot(t)
	dir := update.TasksDir()
	outside := t.TempDir()
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	if err := update.WriteTask(update.NewUpdateTask("cli", 1, 10)); err == nil {
		t.Fatal("WriteTask wrote through a symlinked tasks dir")
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("wrote through the symlink: %v", ents)
	}
}
