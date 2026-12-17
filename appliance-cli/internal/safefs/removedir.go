// Package safefs removes directory trees as root without following symlinks (W4-U r3 follow-up 4:
// update files and staging copies under /var/lib/amastan/update).
package safefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// maxDepth bounds recursion: update files are at most 8 levels deep (agent upload rules) and
// staging copies mirror them.
const maxDepth = 32

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// ErrNotDir is returned when the named entry exists but is not a real directory (a symlink,
// a file, a device): it is left alone.
var ErrNotDir = errors.New("not a real directory")

// OpenDir opens the absolute, clean path dir as a directory without following a symlink in any
// component: each component is opened with openat(O_DIRECTORY|O_NOFOLLOW) relative to the last.
// The caller closes the returned fd.
func OpenDir(dir string) (int, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return -1, fmt.Errorf("safefs: %q is not an absolute clean path", dir)
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return -1, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(dir, "/"), "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, dirFlags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// ValidName reports whether name is one path component that may be removed (no separator,
// not "." or "..", no NUL).
func ValidName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

// RemoveDirBeneath removes the real directory parent/name and everything in it without following
// a symlink anywhere: parent is reached with OpenDir, entries are examined with
// fstatat(AT_SYMLINK_NOFOLLOW), subdirectories are entered with openat(O_DIRECTORY|O_NOFOLLOW)
// and every entry is removed with unlinkat on its directory's fd, so a symlink inside the tree is
// unlinked, never followed. A missing parent or name is not an error; a name that is not a real
// directory is refused with ErrNotDir and left in place.
func RemoveDirBeneath(parent, name string) error {
	if !ValidName(name) {
		return fmt.Errorf("safefs: refusing to remove %q under %s", name, parent)
	}
	pfd, err := OpenDir(parent)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("safefs: open %s: %w", parent, err)
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstatat(pfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("safefs: stat %s/%s: %w", parent, name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("safefs: %s/%s: %w", parent, name, ErrNotDir)
	}
	if err := removeContents(pfd, name, 0); err != nil {
		return fmt.Errorf("safefs: remove %s/%s: %w", parent, name, err)
	}
	if err := unix.Unlinkat(pfd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("safefs: remove %s/%s: %w", parent, name, err)
	}
	return nil
}

func removeContents(parentFd int, name string, depth int) error {
	if depth >= maxDepth {
		return fmt.Errorf("nested deeper than %d levels", maxDepth)
	}
	fd, err := unix.Openat(parentFd, name, dirFlags, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), name)
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, n := range names {
		// Readdirnames drops "." and ".."; never act on them even if a reader returned them.
		if n == "." || n == ".." || !ValidName(n) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(fd, n, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		flags := 0
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if err := removeContents(fd, n, depth+1); err != nil {
				return err
			}
			flags = unix.AT_REMOVEDIR
		}
		if err := unix.Unlinkat(fd, n, flags); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}
