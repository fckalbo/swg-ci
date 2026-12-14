//go:build windows

package dlp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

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

// Sensor watches removable volumes and known sync roots (poll-based, no kernel driver).
type Sensor struct {
	Token        string
	SyncRoots    []string
	OnEvent      func(Event)
	Interval     time.Duration
	stop         chan struct{}
	mu           sync.Mutex
	knownVolumes map[string]string // root -> label
	seenFiles    map[string]time.Time
}

func NewSensor(token string, syncRoots []string, onEvent func(Event)) *Sensor {
	if onEvent == nil {
		onEvent = func(ev Event) {
			_ = AppendSpool(token, ev)
		}
	}
	return &Sensor{
		Token:        token,
		SyncRoots:    syncRoots,
		OnEvent:      onEvent,
		Interval:     5 * time.Second,
		stop:         make(chan struct{}),
		knownVolumes: map[string]string{},
		seenFiles:    map[string]time.Time{},
	}
}

func (s *Sensor) Start() {
	go s.loop()
}

func (s *Sensor) Stop() {
	close(s.stop)
}

func (s *Sensor) loop() {
	ticker := time.NewTicker(s.Interval)
	defer ticker.Stop()
	s.tick()
	for {
		select {
		case <-s.stop:
			return
		case <-ticker.C:
			s.tick()
		}
	}
}

func (s *Sensor) tick() {
	s.pollRemovable()
	s.pollSyncRoots()
}

func getLogicalDrives() uint32 {
	r, _, _ := procGetLogicalDrives.Call()
	return uint32(r)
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
	return windows.UTF16ToString(label[:])
}

func (s *Sensor) pollRemovable() {
	mask := getLogicalDrives()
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
		label := volumeLabel(root)
		current[root] = label
		s.mu.Lock()
		_, known := s.knownVolumes[root]
		s.mu.Unlock()
		if !known {
			s.emit(Event{
				Path:       root,
				FileName:   label,
				DestClass:  "usb",
				DestLabel:  fmt.Sprintf("%s (%s)", root, label),
				Action:     "mount",
				OccurredAt: time.Now().UTC().Format(time.RFC3339),
				LocalUser:  os.Getenv("USERNAME"),
			})
		}
		s.scanTree(root, "usb", fmt.Sprintf("%s (%s)", root, label))
	}
	s.mu.Lock()
	for root, label := range s.knownVolumes {
		if _, ok := current[root]; !ok {
			s.emit(Event{
				Path:       root,
				FileName:   label,
				DestClass:  "usb",
				DestLabel:  fmt.Sprintf("%s (%s)", root, label),
				Action:     "unmount",
				OccurredAt: time.Now().UTC().Format(time.RFC3339),
				LocalUser:  os.Getenv("USERNAME"),
			})
		}
	}
	s.knownVolumes = current
	s.mu.Unlock()
}

func (s *Sensor) pollSyncRoots() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	roots := s.SyncRoots
	if len(roots) == 0 {
		roots = []string{"OneDrive", "Dropbox", "Box", "Google Drive"}
	}
	for _, name := range roots {
		candidates := []string{
			filepath.Join(home, name),
			filepath.Join(home, "Documents", name),
		}
		for _, root := range candidates {
			if st, err := os.Stat(root); err == nil && st.IsDir() {
				s.scanTree(root, "sync_folder", name)
			}
		}
	}
}

func (s *Sensor) scanTree(root, destClass, destLabel string) {
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		// Depth / size guard — visibility sample, not full FIM.
		rel, _ := filepath.Rel(root, path)
		if strings.Count(rel, string(os.PathSeparator)) > 4 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		// Only recently modified files (last 2 intervals).
		if time.Since(info.ModTime()) > 15*time.Second {
			return nil
		}
		key := path + "|" + info.ModTime().UTC().Format(time.RFC3339Nano)
		s.mu.Lock()
		if _, ok := s.seenFiles[key]; ok {
			s.mu.Unlock()
			return nil
		}
		s.seenFiles[key] = time.Now()
		// Cap memory
		if len(s.seenFiles) > 5000 {
			s.seenFiles = map[string]time.Time{}
		}
		s.mu.Unlock()

		ev := NewFileEvent(path, destClass, destLabel, "write")
		s.emit(ev)
		return nil
	})
}

func (s *Sensor) emit(ev Event) {
	if s.OnEvent != nil {
		s.OnEvent(ev)
	}
}
