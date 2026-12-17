package safefs

// Helpers that work beneath a directory fd (opened with OpenDir): every component is opened with
// openat(O_DIRECTORY|O_NOFOLLOW), so a symlink anywhere is refused and never followed; files are
// created O_EXCL|O_NOFOLLOW and replaced with renameat (the final component is replaced, never
// followed); nothing is reached again through a path a swap could redirect. W4-U rollback slots:
// the update's rollback point and the files it restores under the install root.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const fileFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

// ValidRel reports whether rel is a clean, relative, slash-separated path whose every component
// is a ValidName (no "", ".", "..", NUL or leading slash).
func ValidRel(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || len(rel) > 4096 {
		return false
	}
	for _, p := range strings.Split(rel, "/") {
		if !ValidName(p) {
			return false
		}
	}
	return true
}

func splitRel(rel string) ([]string, error) {
	if rel == "" || rel == "." {
		return nil, nil
	}
	if !ValidRel(rel) {
		return nil, fmt.Errorf("safefs: %q is not a clean relative path", rel)
	}
	return strings.Split(rel, "/"), nil
}

// OpenDirAt opens the directory rel beneath dirFd ("" or "." is dirFd itself, duplicated). A
// symlink or non-directory on the way is refused. A missing component returns an error matching
// os.ErrNotExist, and missing lists the rel path of that component and of every one below it,
// outermost first. The caller closes fd.
func OpenDirAt(dirFd int, rel string) (fd int, missing []string, err error) {
	parts, err := splitRel(rel)
	if err != nil {
		return -1, nil, err
	}
	fd, err = unix.Dup(dirFd)
	if err != nil {
		return -1, nil, err
	}
	for i, part := range parts {
		next, err := unix.Openat(fd, part, dirFlags, 0)
		_ = unix.Close(fd)
		if errors.Is(err, unix.ENOENT) {
			for j := i; j < len(parts); j++ {
				missing = append(missing, strings.Join(parts[:j+1], "/"))
			}
			return -1, missing, fmt.Errorf("safefs: %s: %w", strings.Join(parts[:i+1], "/"), os.ErrNotExist)
		}
		if err != nil {
			return -1, nil, fmt.Errorf("safefs: %s is not a real directory: %w", strings.Join(parts[:i+1], "/"), err)
		}
		fd = next
	}
	return fd, nil, nil
}

// MkdirAllAt is OpenDirAt that makes missing components (mkdirat, then fchmod mode so the umask
// does not change it). created lists the rel paths it made, outermost first.
func MkdirAllAt(dirFd int, rel string, mode uint32) (fd int, created []string, err error) {
	parts, err := splitRel(rel)
	if err != nil {
		return -1, nil, err
	}
	fd, err = unix.Dup(dirFd)
	if err != nil {
		return -1, nil, err
	}
	for i, part := range parts {
		sub := strings.Join(parts[:i+1], "/")
		next, err := unix.Openat(fd, part, dirFlags, 0)
		if errors.Is(err, unix.ENOENT) {
			merr := unix.Mkdirat(fd, part, mode)
			if merr != nil && !errors.Is(merr, unix.EEXIST) {
				_ = unix.Close(fd)
				return -1, created, fmt.Errorf("safefs: make %s: %w", sub, merr)
			}
			next, err = unix.Openat(fd, part, dirFlags, 0)
			if err == nil && merr == nil {
				created = append(created, sub)
				if cerr := unix.Fchmod(next, mode); cerr != nil {
					_ = unix.Close(next)
					err = cerr
				}
			}
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, created, fmt.Errorf("safefs: %s is not a real directory: %w", sub, err)
		}
		fd = next
	}
	return fd, created, nil
}

// CreateFileAt creates name in dirFd (O_CREAT|O_EXCL|O_NOFOLLOW, perm applied with fchmod so the
// umask does not change it), copies r into it, fsyncs and closes it. An existing name is refused.
func CreateFileAt(dirFd int, name string, r io.Reader, perm uint32) (int64, error) {
	if !ValidName(name) {
		return 0, fmt.Errorf("safefs: refusing to create %q", name)
	}
	fd, err := unix.Openat(dirFd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fd), name)
	n, err := io.Copy(f, r)
	if err == nil {
		err = f.Chmod(os.FileMode(perm))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = unix.Unlinkat(dirFd, name, 0)
		return n, err
	}
	return n, nil
}

// CreateTempAt writes r to a new hidden sibling of name in dirFd (CreateFileAt: O_EXCL,
// O_NOFOLLOW, perm, fsync) and returns its name, for the caller to renameat over name once every
// file of a set is ready (or to unlink).
func CreateTempAt(dirFd int, name string, r io.Reader, perm uint32) (string, error) {
	if !ValidName(name) {
		return "", fmt.Errorf("safefs: refusing a temp file for %q", name)
	}
	tmp, err := tempName(name)
	if err != nil {
		return "", err
	}
	if _, err := CreateFileAt(dirFd, tmp, r, perm); err != nil {
		return "", err
	}
	return tmp, nil
}

// ReplaceFileAt writes r to a new root-only temp file in dirFd and renames it over name, so a
// reader sees the old or the new bytes, never a mix, and the final component is replaced, never
// followed. perm is set (fchmod) and, as root with uid and gid >= 0, the owner (fchown) before the
// rename. check, when not nil, runs after the bytes are written and before the rename: an error
// keeps name as it was.
func ReplaceFileAt(dirFd int, name string, r io.Reader, perm uint32, uid, gid int, check func() error) error {
	if !ValidName(name) {
		return fmt.Errorf("safefs: refusing to replace %q", name)
	}
	tmp, err := tempName(name)
	if err != nil {
		return err
	}
	fd, err := unix.Openat(dirFd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	ok := false
	defer func() {
		if !ok {
			_ = unix.Unlinkat(dirFd, tmp, 0)
		}
	}()
	_, err = io.Copy(f, r)
	if err == nil && uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		err = f.Chown(uid, gid)
	}
	if err == nil {
		err = f.Chmod(os.FileMode(perm))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	if err := unix.Renameat(dirFd, tmp, dirFd, name); err != nil {
		return err
	}
	ok = true
	return nil
}

// tempName is a hidden, random sibling name for name (O_EXCL makes a clash fail, never reuse).
func tempName(name string) (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	t := "." + name + ".amastan-" + hex.EncodeToString(b)
	if len(t) > 255 {
		t = ".amastan-" + hex.EncodeToString(b)
	}
	return t, nil
}

// OpenFileAt opens the regular file name in dirFd read-only without following a symlink and
// without blocking on a FIFO; anything but a regular file is refused. st is the opened file's stat.
func OpenFileAt(dirFd int, name string) (*os.File, unix.Stat_t, error) {
	var st unix.Stat_t
	if !ValidName(name) {
		return nil, st, fmt.Errorf("safefs: refusing to open %q", name)
	}
	fd, err := unix.Openat(dirFd, name, fileFlags, 0)
	if err != nil {
		return nil, st, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, st, fmt.Errorf("safefs: %s is not a regular file", name)
	}
	return os.NewFile(uintptr(fd), name), st, nil
}

// Lstat is fstatat(dirFd, name, AT_SYMLINK_NOFOLLOW). A missing name returns an error matching
// os.ErrNotExist.
func Lstat(dirFd int, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if !ValidName(name) {
		return st, fmt.Errorf("safefs: refusing to stat %q", name)
	}
	err := unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	return st, err
}

// RemoveFileAt unlinks name in dirFd when it is a regular file or a symlink (the link itself,
// never its target). A missing name is not an error; a directory or any other entry is refused.
func RemoveFileAt(dirFd int, name string) error {
	st, err := Lstat(dirFd, name)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG, unix.S_IFLNK:
	default:
		return fmt.Errorf("safefs: %s is not a file; refusing to remove it", name)
	}
	if err := unix.Unlinkat(dirFd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// RemoveEmptyDirAt removes the directory rel beneath dirFd when it is empty. A missing or
// non-empty directory is left alone (no error); a symlink on the way is refused.
func RemoveEmptyDirAt(dirFd int, rel string) error {
	parts, err := splitRel(rel)
	if err != nil || len(parts) == 0 {
		return fmt.Errorf("safefs: refusing to remove directory %q", rel)
	}
	pfd, _, err := OpenDirAt(dirFd, strings.Join(parts[:len(parts)-1], "/"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(pfd)
	leaf := parts[len(parts)-1]
	st, err := Lstat(pfd, leaf)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("safefs: %s: %w", rel, ErrNotDir)
	}
	err = unix.Unlinkat(pfd, leaf, unix.AT_REMOVEDIR)
	if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) {
		return nil
	}
	return err
}

// RemoveBeneath removes parent/name whatever it is: a real directory tree (RemoveDirBeneath, no
// link followed inside it) or a single entry of any other kind (unlinked, a symlink itself and
// never its target). A missing parent or name is not an error.
func RemoveBeneath(parent, name string) error {
	err := RemoveDirBeneath(parent, name)
	if !errors.Is(err, ErrNotDir) {
		return err
	}
	pfd, err := OpenDir(parent)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(pfd)
	if err := unix.Unlinkat(pfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("safefs: remove %s/%s: %w", parent, name, err)
	}
	return nil
}
