//go:build linux

package channels

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// inotifyTree calls onFile for every file written (closed after writing) or moved in under root,
// down to maxDepth folders. A folder created or moved in is watched too, and the files already
// in it are reported (a recursive copy writes them before the watch exists). It returns nil when
// root is unmounted or removed or ctx ends, and an error when inotify cannot watch root (the
// caller then polls) or its queue overflowed. Read-only: it never touches the files.
func inotifyTree(ctx context.Context, root string, maxDepth int, onFile func(path string)) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	const mask = unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_CREATE |
		unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW
	type watch struct {
		dir   string
		depth int
	}
	watches := map[int32]watch{}
	rootWd := int32(-1)

	var addTree func(dir string, depth int, report bool) error
	addTree = func(dir string, depth int, report bool) error {
		wd, err := unix.InotifyAddWatch(fd, dir, mask)
		if err != nil {
			return err
		}
		watches[int32(wd)] = watch{dir: dir, depth: depth}
		if rootWd < 0 {
			rootWd = int32(wd)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			switch {
			case e.Type()&os.ModeSymlink != 0:
			case e.IsDir():
				if depth < maxDepth {
					_ = addTree(p, depth+1, report)
				}
			case report && e.Type().IsRegular():
				onFile(p)
			}
		}
		return nil
	}
	if err := addTree(root, 0, false); err != nil {
		return err
	}

	buf := make([]byte, 64*1024)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 500)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			continue
		}
		r, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		for off := 0; off+unix.SizeofInotifyEvent <= r; {
			ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
			nameBytes := buf[off+unix.SizeofInotifyEvent : off+unix.SizeofInotifyEvent+int(ev.Len)]
			off += unix.SizeofInotifyEvent + int(ev.Len)
			name := string(bytes.TrimRight(nameBytes, "\x00"))

			if ev.Mask&unix.IN_Q_OVERFLOW != 0 {
				return errors.New("inotify queue overflow")
			}
			if ev.Mask&unix.IN_UNMOUNT != 0 {
				return nil
			}
			w, ok := watches[ev.Wd]
			if ev.Mask&unix.IN_IGNORED != 0 {
				delete(watches, ev.Wd)
				if ev.Wd == rootWd {
					return nil
				}
				continue
			}
			if !ok || name == "" || strings.ContainsRune(name, '/') {
				continue
			}
			p := filepath.Join(w.dir, name)
			switch {
			case ev.Mask&unix.IN_ISDIR != 0:
				if ev.Mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 && w.depth < maxDepth {
					_ = addTree(p, w.depth+1, true)
				}
			case ev.Mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO) != 0:
				onFile(p)
			}
		}
	}
}
