package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func openRoot(t *testing.T, dir string) int {
	t.Helper()
	fd, err := OpenDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func TestOpenDirAtRefusesLinksAndReportsMissing(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	mustWrite(t, filepath.Join(root, "a", "b", "f"), "x")
	if err := os.Symlink(outside, filepath.Join(root, "a", "link")); err != nil {
		t.Fatal(err)
	}
	rfd := openRoot(t, root)

	fd, _, err := OpenDirAt(rfd, "a/b")
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	if _, _, err := OpenDirAt(rfd, "a/link"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlinked dir: %v, want a refusal", err)
	}
	_, missing, err := OpenDirAt(rfd, "a/x/y")
	if !errors.Is(err, os.ErrNotExist) || strings.Join(missing, ",") != "a/x,a/x/y" {
		t.Fatalf("missing: %v %v", missing, err)
	}
	for _, bad := range []string{"/a", "a/../b", "a//b", "./a"} {
		if _, _, err := OpenDirAt(rfd, bad); err == nil {
			t.Fatalf("rel %q accepted", bad)
		}
	}
}

func TestMkdirAllAtMakesRootOnlyDirsAndRefusesLinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	rfd := openRoot(t, root)
	fd, created, err := MkdirAllAt(rfd, "c/d/e", 0o750)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	if strings.Join(created, ",") != "c,c/d,c/d/e" {
		t.Fatalf("created %v", created)
	}
	fi, err := os.Stat(filepath.Join(root, "c/d/e"))
	if err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("mode %v %v", fi, err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "c", "out")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := MkdirAllAt(rfd, "c/out/new", 0o750); err == nil {
		t.Fatal("made a directory through a symlink")
	}
	if _, err := os.Lstat(filepath.Join(outside, "new")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created outside: %v", err)
	}
}

func TestReplaceFileAtReplacesALinkWithoutFollowingIt(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "target")
	mustWrite(t, target, "outside")
	if err := os.Symlink(target, filepath.Join(root, "cfg")); err != nil {
		t.Fatal(err)
	}
	rfd := openRoot(t, root)
	if err := ReplaceFileAt(rfd, "cfg", strings.NewReader("new"), 0o644, -1, -1, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "outside" {
		t.Fatalf("wrote through the link: %q", b)
	}
	fi, err := os.Lstat(filepath.Join(root, "cfg"))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
		t.Fatalf("cfg %v %v", fi, err)
	}
	// A failing check keeps the old bytes and leaves no temp file.
	err = ReplaceFileAt(rfd, "cfg", strings.NewReader("bad"), 0o644, -1, -1, func() error { return errors.New("digest") })
	if err == nil {
		t.Fatal("check ignored")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "cfg")); string(b) != "new" {
		t.Fatalf("cfg after a refused replace: %q", b)
	}
	ents, _ := os.ReadDir(root)
	if len(ents) != 1 {
		t.Fatalf("temp left: %v", ents)
	}
}

func TestCreateFileAtAndOpenFileAtRefuseLinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "target")
	mustWrite(t, target, "outside")
	if err := os.Symlink(target, filepath.Join(root, "l")); err != nil {
		t.Fatal(err)
	}
	rfd := openRoot(t, root)
	if _, err := CreateFileAt(rfd, "l", strings.NewReader("x"), 0o600); err == nil {
		t.Fatal("created through a link")
	}
	if _, _, err := OpenFileAt(rfd, "l"); err == nil {
		t.Fatal("opened through a link")
	}
	if b, _ := os.ReadFile(target); string(b) != "outside" {
		t.Fatalf("target changed: %q", b)
	}
	if _, err := CreateFileAt(rfd, "f", strings.NewReader("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, st, err := OpenFileAt(rfd, "f")
	if err != nil || st.Size != 3 || st.Mode&0o777 != 0o600 {
		t.Fatalf("open f: %v %+v", err, st)
	}
	_ = f.Close()
	if err := unix.Mkfifo(filepath.Join(root, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenFileAt(rfd, "fifo"); err == nil {
		t.Fatal("opened a FIFO")
	}
}

func TestRemoveFileAtAndRemoveEmptyDirAt(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "target")
	mustWrite(t, target, "outside")
	mustWrite(t, filepath.Join(root, "d", "f"), "x")
	if err := os.Symlink(target, filepath.Join(root, "d", "l")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "d", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	rfd := openRoot(t, root)
	dfd, _, err := OpenDirAt(rfd, "d")
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	for _, n := range []string{"f", "l", "missing"} {
		if err := RemoveFileAt(dfd, n); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if b, _ := os.ReadFile(target); string(b) != "outside" {
		t.Fatalf("followed the link: %q", b)
	}
	if err := RemoveFileAt(dfd, "sub"); err == nil {
		t.Fatal("removed a directory as a file")
	}
	mustWrite(t, filepath.Join(root, "d", "sub", "keep"), "k")
	if err := RemoveEmptyDirAt(rfd, "d/sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "d", "sub", "keep")); err != nil {
		t.Fatalf("non-empty dir removed: %v", err)
	}
	if err := os.Remove(filepath.Join(root, "d", "sub", "keep")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEmptyDirAt(rfd, "d/sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "d", "sub")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty dir kept: %v", err)
	}
	if err := RemoveEmptyDirAt(rfd, "d/sub"); err != nil {
		t.Fatalf("missing dir: %v", err)
	}
}

func TestRemoveBeneathUnlinksALinkAndRemovesATree(t *testing.T) {
	parent := t.TempDir()
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "keep"), "keep")
	if err := os.Symlink(outside, filepath.Join(parent, "slot")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveBeneath(parent, "slot"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "slot")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("link kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Fatalf("target removed: %v", err)
	}
	mustWrite(t, filepath.Join(parent, "tree", "a", "b"), "x")
	if err := RemoveBeneath(parent, "tree"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "tree")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tree kept: %v", err)
	}
	if err := RemoveBeneath(parent, "tree"); err != nil {
		t.Fatalf("missing: %v", err)
	}
}
