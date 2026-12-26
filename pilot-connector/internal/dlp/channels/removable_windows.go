//go:build windows

package channels

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"golang.org/x/sys/windows"
)

const (
	driveRemovable = 2
	driveCDROM     = 5
)

var (
	kernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetDriveTypeW         = kernel32.NewProc("GetDriveTypeW")
	procGetLogicalDrives      = kernel32.NewProc("GetLogicalDrives")
	procGetVolumeInformationW = kernel32.NewProc("GetVolumeInformationW")
)

// RemovableWatcher uses PnP-ish polling + ReadDirectoryChangesW per mounted root.
type RemovableWatcher struct {
	OnEvent func(dlp.Event)
	// OnFile, when set, takes each file written on a drive instead of OnEvent, before anything
	// reads it: the hub hashes and scans it only for a switch that asks (W7 AS-6).
	OnFile  func(path, destClass, label, action string)
	mu      sync.Mutex
	known   map[string]string
	cancels map[string]context.CancelFunc
}

func NewRemovableWatcher(on func(dlp.Event)) *RemovableWatcher {
	return &RemovableWatcher{
		OnEvent: on,
		known:   map[string]string{},
		cancels: map[string]context.CancelFunc{},
	}
}

func (w *RemovableWatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	w.reconcile(ctx)
	for {
		select {
		case <-ctx.Done():
			w.stopAll()
			return
		case <-ticker.C:
			w.reconcile(ctx)
		}
	}
}

func (w *RemovableWatcher) stopAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for root, cancel := range w.cancels {
		cancel()
		delete(w.cancels, root)
	}
	w.known = map[string]string{}
}

func (w *RemovableWatcher) reconcile(ctx context.Context) {
	mask := uint32(0)
	if r, _, _ := procGetLogicalDrives.Call(); r != 0 {
		mask = uint32(r)
	}
	current := map[string]string{}
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		dt := getDriveType(root)
		if dt != driveRemovable && dt != driveCDROM {
			continue
		}
		destClass := domain.DestUSB
		if dt == driveCDROM {
			destClass = domain.DestBurn
		}
		label := volumeLabel(root)
		current[root] = label

		w.mu.Lock()
		_, seen := w.known[root]
		w.mu.Unlock()
		if !seen {
			if w.OnEvent != nil {
				w.OnEvent(dlp.Event{
					CorrelationID: dlp.NewCorrelationID(),
					Path:          root,
					DestClass:     destClass,
					DestLabel:     label,
					Action:        "mount",
					OccurredAt:    time.Now().UTC().Format(time.RFC3339),
					LocalUser:     os.Getenv("USERNAME"),
				})
			}
			cctx, cancel := context.WithCancel(ctx)
			w.mu.Lock()
			w.known[root] = label
			w.cancels[root] = cancel
			w.mu.Unlock()
			go w.watchDir(cctx, root, destClass, label)
		}
	}

	w.mu.Lock()
	for root, label := range w.known {
		if _, ok := current[root]; ok {
			continue
		}
		if cancel, ok := w.cancels[root]; ok {
			cancel()
			delete(w.cancels, root)
		}
		delete(w.known, root)
		if w.OnEvent != nil {
			w.OnEvent(dlp.Event{
				CorrelationID: dlp.NewCorrelationID(),
				Path:          root,
				DestClass:     domain.DestUSB,
				DestLabel:     label,
				Action:        "unmount",
				OccurredAt:    time.Now().UTC().Format(time.RFC3339),
				LocalUser:     os.Getenv("USERNAME"),
			})
		}
	}
	w.mu.Unlock()
}

func (w *RemovableWatcher) watchDir(ctx context.Context, root, destClass, label string) {
	// ReadDirectoryChangesW via polling walk of recent files as Day-1 fallback when
	// exclusive handle fails; also try native notify.
	if err := watchReadDirectoryChanges(ctx, root, func(path, action string) {
		if w.OnEvent == nil && w.OnFile == nil {
			return
		}
		st, err := os.Stat(path)
		if err != nil || st.IsDir() {
			return
		}
		if w.OnFile != nil {
			w.OnFile(path, destClass, label, action)
			return
		}
		ev := dlp.NewFileEvent(path, destClass, label, action)
		w.OnEvent(ev)
	}); err != nil {
		// Fallback: light poll of new files under root.
		if w.OnFile != nil {
			pollPaths(ctx, root, 3*time.Second, func(p string) { w.OnFile(p, destClass, label, "write") })
			return
		}
		pollNewFiles(ctx, root, destClass, label, w.OnEvent)
	}
}

func getDriveType(root string) uint32 {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0
	}
	r, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(p)))
	return uint32(r)
}

func volumeLabel(root string) string {
	var label [261]uint16
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return root
	}
	procGetVolumeInformationW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&label[0])),
		uintptr(len(label)),
		0, 0, 0, 0, 0,
	)
	s := windows.UTF16ToString(label[:])
	if s == "" {
		return root
	}
	return s
}

func pollNewFiles(ctx context.Context, root, destClass, label string, on func(dlp.Event)) {
	seen := map[string]time.Time{}
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				rel, _ := filepath.Rel(root, path)
				if strings.Count(rel, string(os.PathSeparator)) > 6 {
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return nil
				}
				if time.Since(info.ModTime()) > 30*time.Second {
					return nil
				}
				if _, ok := seen[path]; ok {
					return nil
				}
				seen[path] = info.ModTime()
				if on != nil {
					on(dlp.NewFileEvent(path, destClass, label, "write"))
				}
				return nil
			})
		}
	}
}
