package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLockSharedAndExclusiveExcludeEachOther(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "amastan", "update-intent.lock")
	reader, err := OpenLock(path) // makes run/amastan (0700) and the file (0600)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("lock dir %v %v, want 0700", fi, err)
	}
	if err := reader.Shared(time.Second); err != nil {
		t.Fatal(err)
	}
	second, err := OpenLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Shared(time.Second); err != nil {
		t.Fatalf("two readers must share: %v", err)
	}
	remover, err := OpenLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := remover.TryExclusive(); err != nil || ok {
		t.Fatalf("exclusive while read: ok=%v err=%v", ok, err)
	}
	if held, err := LockHeld(path); err != nil || !held {
		t.Fatalf("LockHeld while read: %v %v", held, err)
	}
	_ = reader.Close()
	_ = second.Close()
	if ok, err := remover.TryExclusive(); err != nil || !ok {
		t.Fatalf("exclusive once free: ok=%v err=%v", ok, err)
	}
	waiter, err := OpenLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := waiter.Shared(150 * time.Millisecond); !errors.Is(err, ErrLockBusy) {
		t.Fatalf("shared while removing: %v, want ErrLockBusy after the wait", err)
	}
	_ = remover.Close()
	if err := waiter.Shared(time.Second); err != nil {
		t.Fatalf("shared once removal ended: %v", err)
	}
	_ = waiter.Close()
	if held, err := LockHeld(path); err != nil || held {
		t.Fatalf("LockHeld when free: %v %v", held, err)
	}
}

func TestOpenLockNeverFollowsALink(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	// Directory is a link.
	if err := os.Symlink(outside, filepath.Join(base, "run")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLock(filepath.Join(base, "run", "x.lock")); err == nil {
		t.Fatal("lock opened through a linked directory")
	}
	// The file is a link.
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outside, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "x.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLock(filepath.Join(dir, "x.lock")); err == nil {
		t.Fatal("lock opened through a linked file")
	}
	// A FIFO is not a lock file (and opening it does not hang).
	fifo := filepath.Join(dir, "f.lock")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLock(fifo); err == nil {
		t.Fatal("FIFO accepted as a lock file")
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 1 {
		t.Fatalf("written outside: %v", ents)
	}
}
