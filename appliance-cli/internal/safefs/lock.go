package safefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ErrLockBusy is returned when a lock is held by someone else past the wait.
var ErrLockBusy = errors.New("lock held by another process")

// OpenDirCreate is OpenDir that makes a missing component (with mode) below the deepest existing
// one. Every component is reached with openat(O_DIRECTORY|O_NOFOLLOW): a symlink anywhere is
// refused, never followed. The caller closes the returned fd.
func OpenDirCreate(dir string, mode uint32) (int, error) {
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
		if errors.Is(err, unix.ENOENT) {
			if merr := unix.Mkdirat(fd, part, mode); merr != nil && !errors.Is(merr, unix.EEXIST) {
				_ = unix.Close(fd)
				return -1, merr
			}
			next, err = unix.Openat(fd, part, dirFlags, 0)
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// Lock is an flock(2) lock on a regular file opened without following a symlink.
type Lock struct{ f *os.File }

// OpenLock opens the lock file at path (absolute, clean), creating it (0600) and missing
// directories (0700) without following a symlink; anything but a regular file is refused.
func OpenLock(path string) (*Lock, error) {
	dir, name := filepath.Split(path)
	dir = filepath.Clean(dir)
	if !ValidName(name) {
		return nil, fmt.Errorf("safefs: bad lock path %q", path)
	}
	dfd, err := OpenDirCreate(dir, 0o700)
	if err != nil {
		return nil, fmt.Errorf("safefs: lock dir %s: %w", dir, err)
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, name, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("safefs: lock %s: %w", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("safefs: lock %s is not a regular file", path)
	}
	return &Lock{f: os.NewFile(uintptr(fd), path)}, nil
}

// TryExclusive takes the lock exclusively without waiting; false means someone holds it.
func (l *Lock) TryExclusive() (bool, error) {
	err := unix.Flock(int(l.f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

// Shared takes the lock shared, waiting up to wait for an exclusive holder to finish.
func (l *Lock) Shared(wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(int(l.f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		if time.Now().After(deadline) {
			return ErrLockBusy
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Close releases the lock (closing the descriptor drops it).
func (l *Lock) Close() error { return l.f.Close() }

// LockHeld reports whether another process holds the lock at path, shared or exclusive.
func LockHeld(path string) (bool, error) {
	l, err := OpenLock(path)
	if err != nil {
		return false, err
	}
	defer l.Close()
	ok, err := l.TryExclusive()
	if err != nil {
		return false, err
	}
	return !ok, nil
}
