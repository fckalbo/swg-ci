package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const snapshotManifestName = "manifest.json"

type snapshotEntry struct {
	Kind  string `json:"kind,omitempty"`
	Path  string `json:"path,omitempty"`
	File  string `json:"file,omitempty"`
	Value string `json:"value,omitempty"`
	Mode  uint32 `json:"mode,omitempty"`
	UID   int    `json:"uid,omitempty"`
	GID   int    `json:"gid,omitempty"`
}

type snapshotManifest struct {
	Entries []snapshotEntry `json:"entries"`
}

// ManifestEntry is one rollback unit (newest-first when enumerated).
type ManifestEntry struct {
	Kind, Path, File, Value string
	Mode                    uint32
	UID, GID                int
}

func manifestPath() string {
	return filepath.Join(SnapshotDir(), manifestName())
}

func manifestName() string { return snapshotManifestName }

// WritableSnapshotPath reports whether path may be snapshotted or restored.
func WritableSnapshotPath(path string) bool {
	path = filepath.Clean(path)
	switch path {
	case "/etc/hostname", "/etc/timezone", "/etc/amastan/runtime.env",
		ChronySourcesPath:
		return true
	default:
		if strings.HasPrefix(path, "/etc/netplan/") && strings.HasSuffix(path, ".yaml") {
			return pathRe.MatchString(path)
		}
	}
	return false
}

func loadManifest() (*snapshotManifest, error) {
	p := manifestPath()
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &snapshotManifest{}, nil
		}
		return nil, err
	}
	var m snapshotManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func saveManifest(m *snapshotManifest) error {
	if err := os.MkdirAll(SnapshotDir(), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(manifestPath(), b, 0o600)
}

func entryKey(ent snapshotEntry) string {
	kind := ent.Kind
	if kind == "" {
		kind = SnapKindFile
	}
	return kind + "\x00" + ent.Path
}

func upsertEntry(entries []snapshotEntry, ent snapshotEntry) []snapshotEntry {
	if ent.Kind == "" {
		ent.Kind = SnapKindFile
	}
	key := entryKey(ent)
	for i, e := range entries {
		if entryKey(e) == key {
			entries[i] = ent
			return entries
		}
	}
	return append(entries, ent)
}

func nextSnapshotBlobID(m *snapshotManifest) string {
	max := 0
	for _, e := range m.Entries {
		if n, ok := snapshotBlobSerial(e.File); ok && n > max {
			max = n
		}
	}
	if entries, err := os.ReadDir(SnapshotDir()); err == nil {
		for _, ent := range entries {
			if n, ok := snapshotBlobSerial(ent.Name()); ok && n > max {
				max = n
			}
		}
	}
	return fmt.Sprintf("snap-%d.bin", max+1)
}

func snapshotBlobSerial(name string) (int, bool) {
	base := filepath.Base(name)
	if !strings.HasPrefix(base, "snap-") || !strings.HasSuffix(base, ".bin") {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(base, "snap-"), ".bin"))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func fileOwner(path string) (uid, gid int) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, 0
	}
	return int(st.Uid), int(st.Gid)
}

// SnapshotLive records a pre-apply runtime value (hostname, timezone, …).
func SnapshotLive(kind, value string) error {
	m, err := loadManifest()
	if err != nil {
		return err
	}
	ent := snapshotEntry{Kind: kind, Path: kind, Value: value}
	m.Entries = upsertEntry(m.Entries, ent)
	return saveManifest(m)
}

// SnapshotLiveBlob stores a JSON blob for a live kind (e.g. network).
func SnapshotLiveBlob(kind string, data []byte) error {
	if err := os.MkdirAll(SnapshotDir(), 0o750); err != nil {
		return err
	}
	m, err := loadManifest()
	if err != nil {
		return err
	}
	id := nextSnapshotBlobID(m)
	if err := os.WriteFile(filepath.Join(SnapshotDir(), id), data, 0o600); err != nil {
		return err
	}
	ent := snapshotEntry{Kind: kind, Path: kind, File: id}
	m.Entries = upsertEntry(m.Entries, ent)
	return saveManifest(m)
}

// SnapshotFileManifested records an allowlisted file before mutation.
func SnapshotFileManifested(logicalPath string) error {
	if !WritableSnapshotPath(logicalPath) {
		return fmt.Errorf("snapshot: path %q not allowed", logicalPath)
	}
	src := PathInRoot(logicalPath)
	st, err := os.Stat(src)
	if err != nil {
		if os.IsNotExist(err) {
			return SnapshotMissing(logicalPath)
		}
		return err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	m, err := loadManifest()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(SnapshotDir(), 0o750); err != nil {
		return err
	}
	id := nextSnapshotBlobID(m)
	dest := filepath.Join(SnapshotDir(), id)
	if err := os.WriteFile(dest, data, 0o600); err != nil {
		return err
	}
	uid, gid := fileOwner(src)
	ent := snapshotEntry{
		Kind: SnapKindFile,
		Path: filepath.Clean(logicalPath),
		File: id,
		Mode: uint32(st.Mode().Perm()),
		UID:  uid,
		GID:  gid,
	}
	m.Entries = upsertEntry(m.Entries, ent)
	return saveManifest(m)
}

// SnapshotMissing records that a path had no prior file (for restore → delete).
func SnapshotMissing(logicalPath string) error {
	if !WritableSnapshotPath(logicalPath) {
		return errors.New("snapshot: path not allowed")
	}
	m, err := loadManifest()
	if err != nil {
		return err
	}
	ent := snapshotEntry{Kind: SnapKindFile, Path: filepath.Clean(logicalPath), File: ""}
	m.Entries = upsertEntry(m.Entries, ent)
	return saveManifest(m)
}

// RestoreSnapshotManifested restores one file manifest entry.
func RestoreSnapshotManifested(logicalPath string) error {
	if !WritableSnapshotPath(logicalPath) {
		return fmt.Errorf("restore: path %q not allowed", logicalPath)
	}
	m, err := loadManifest()
	if err != nil {
		return err
	}
	var found *snapshotEntry
	clean := filepath.Clean(logicalPath)
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Kind != SnapKindFile && e.Kind != "" {
			continue
		}
		if e.Kind == "" {
			e.Kind = SnapKindFile
		}
		if e.Path == clean {
			found = e
			break
		}
	}
	if found == nil || found.File == "" {
		return EnsureFileAbsent(logicalPath)
	}
	data, err := os.ReadFile(filepath.Join(SnapshotDir(), found.File))
	if err != nil {
		return err
	}
	target := PathInRoot(logicalPath)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(found.Mode)
	if err := os.WriteFile(target, data, mode); err != nil {
		return err
	}
	if found.UID != 0 || found.GID != 0 {
		_ = os.Chown(target, found.UID, found.GID)
	}
	return nil
}

// ManifestEntriesNewestFirst returns manifest rows in rollback order.
func ManifestEntriesNewestFirst() ([]ManifestEntry, error) {
	m, err := loadManifest()
	if err != nil {
		return nil, err
	}
	out := make([]ManifestEntry, 0, len(m.Entries))
	for i := len(m.Entries) - 1; i >= 0; i-- {
		e := m.Entries[i]
		kind := e.Kind
		if kind == "" {
			kind = SnapKindFile
		}
		out = append(out, ManifestEntry{
			Kind: kind, Path: e.Path, File: e.File, Value: e.Value,
			Mode: e.Mode, UID: e.UID, GID: e.GID,
		})
	}
	return out, nil
}

// ReadManifestBlob loads a snapshot blob by id.
func ReadManifestBlob(file string) ([]byte, error) {
	return os.ReadFile(filepath.Join(SnapshotDir(), file))
}

// EnsureFileAbsent removes path if present; missing path is success.
func EnsureFileAbsent(logicalPath string) error {
	if !WritableSnapshotPath(logicalPath) {
		return fmt.Errorf("absent: path %q not allowed", logicalPath)
	}
	err := os.Remove(PathInRoot(logicalPath))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RestoreEntryIdempotent applies one manifest entry (best-effort; verify afterward).
func RestoreEntryIdempotent(ent ManifestEntry) {
	switch ent.Kind {
	case SnapKindFile, "":
		if !WritableSnapshotPath(ent.Path) {
			return
		}
		_ = RestoreSnapshotManifested(ent.Path)
	}
}
