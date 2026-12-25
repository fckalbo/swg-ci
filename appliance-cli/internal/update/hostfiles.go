package update

// W9 item 7 round 3, Q-ROLLBACK-NEW-SOURCE (A) (RULINGS (CTO) W9 ITEM 7 ROUND 3): the host files an
// update's refresh installs (amastan-priv liveRefreshHostUnits) are put back by a rollback exactly
// as they were before the update, never re-installed from the restored sources (a source the
// update added is gone after the rollback).
//
// Before it installs anything the refresh records, in this run's rollback point:
//
//	host-files/host.json  {"format":1,"files":[{path, existed, mode, uid, gid, size, sha256}, ...]}
//	host-files/<n>        the bytes of files[n] when it existed (0600)
//
// The record travels with the point (into previous/ on a healthy update). restoreSlot puts each
// file back (its bytes, mode and owner) or deletes one that did not exist, after checking every
// kept copy against its size and sha256; amastan-priv's rollback restart then reloads systemd.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	hostFilesDirName    = "host-files"
	hostRecordName      = "host.json"
	hostRecordFormat    = 1
	maxHostFileBytes    = 4 << 20
	maxHostRecordBytes  = 1 << 20
	hostFilesTmpDirName = "host-files.tmp"
)

var hostModeRe = regexp.MustCompile(`^[0-7]{4}$`)

// hostFilePrefixes are the host trees a refresh installs into; a record naming another path is refused.
var hostFilePrefixes = []string{"/etc/systemd/system/", "/etc/ssh/sshd_config.d/", "/etc/sysctl.d/", "/usr/local/sbin/", "/usr/lib/amastan/"}

// HostFilePrior is one host file's state before an update's refresh.
type HostFilePrior struct {
	Path    string `json:"path"` // the host path (not under the test live root)
	Existed bool   `json:"existed"`
	Mode    string `json:"mode,omitempty"` // four octal digits
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
}

type hostRecord struct {
	Format int             `json:"format"`
	Files  []HostFilePrior `json:"files"`
}

func validHostPath(p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("update: host file %q is not a clean absolute path", p)
	}
	for _, pre := range hostFilePrefixes {
		if strings.HasPrefix(p, pre) {
			return nil
		}
	}
	return fmt.Errorf("update: host file %q is outside the trees an update refreshes", p)
}

// RecordHostFilesPrior records the state of each host path (as amastan-priv is about to install
// them) in this run's rollback point. Without a rollback point (a restart outside an apply) there is
// nothing to roll back to and nothing is recorded. A record already there is kept: it is the state
// before this update's first refresh.
func RecordHostFilesPrior(paths []string) error {
	point := RollbackPointDir()
	st, err := os.Lstat(point)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("update: rollback point %s is not a directory", point)
	}
	dir := filepath.Join(point, hostFilesDirName)
	if _, err := os.Lstat(filepath.Join(dir, hostRecordName)); err == nil {
		return nil
	}
	tmp := filepath.Join(point, hostFilesTmpDirName)
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil { // a record cut before host.json was renamed in
		return err
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	rec := hostRecord{Format: hostRecordFormat, Files: []HostFilePrior{}}
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] {
			continue
		}
		seen[p] = true
		if err := validHostPath(p); err != nil {
			return err
		}
		// W9 item 7 rebase round, C: opened once beneath the live root, no symlink followed (hostfs.go).
		hf, err := ReadHostFile(p, maxHostFileBytes)
		if err != nil {
			return fmt.Errorf("update: record host file %s: %w", p, err)
		}
		if !hf.Exists {
			rec.Files = append(rec.Files, HostFilePrior{Path: p})
			continue
		}
		sum := sha256.Sum256(hf.Body)
		if err := writeSynced(filepath.Join(tmp, strconv.Itoa(len(rec.Files))), hf.Body); err != nil {
			return err
		}
		rec.Files = append(rec.Files, HostFilePrior{
			Path: p, Existed: true, Mode: fmt.Sprintf("%04o", hf.Mode),
			UID: hf.UID, GID: hf.GID, Size: int64(len(hf.Body)), SHA256: hex.EncodeToString(sum[:]),
		})
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(tmp, hostRecordName), raw); err != nil {
		return err
	}
	if err := syncDir(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return err
	}
	return syncDir(point)
}

func writeSynced(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// readHostRecord reads slot's host record (nil, nil when it has none), strictly.
func readHostRecord(slotDir string) (*hostRecord, error) {
	dir := filepath.Join(slotDir, hostFilesDirName)
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("update: %s is not a directory", dir)
	}
	f, err := os.Open(filepath.Join(dir, hostRecordName))
	if err != nil {
		return nil, fmt.Errorf("update: host record: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxHostRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxHostRecordBytes {
		return nil, fmt.Errorf("update: host record larger than %d bytes", maxHostRecordBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rec hostRecord
	if err := dec.Decode(&rec); err != nil {
		return nil, fmt.Errorf("update: host record: %w", err)
	}
	if rec.Format != hostRecordFormat {
		return nil, fmt.Errorf("update: host record format %d (this updater reads %d)", rec.Format, hostRecordFormat)
	}
	return &rec, nil
}

// restoreHostFiles puts every recorded host file back as it was (or deletes one that did not
// exist). Every kept copy is checked first: a copy that does not match its record changes nothing.
func restoreHostFiles(slotDir string) error {
	rec, err := readHostRecord(slotDir)
	if err != nil || rec == nil {
		return err
	}
	dir := filepath.Join(slotDir, hostFilesDirName)
	bodies := make([][]byte, len(rec.Files))
	modes := make([]uint32, len(rec.Files))
	for i, f := range rec.Files {
		if err := validHostPath(f.Path); err != nil {
			return err
		}
		if !f.Existed {
			continue
		}
		mode, err := strconv.ParseUint(f.Mode, 8, 32)
		if err != nil || !hostModeRe.MatchString(f.Mode) {
			return fmt.Errorf("update: host file %s: recorded mode %q", f.Path, f.Mode)
		}
		modes[i] = uint32(mode)
		body, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)))
		sum := sha256.Sum256(body)
		if err != nil || int64(len(body)) != f.Size || !strings.EqualFold(hex.EncodeToString(sum[:]), f.SHA256) {
			return fmt.Errorf("update: host file %s: the kept copy does not match its record (%v); nothing is put back", f.Path, err)
		}
		bodies[i] = body
	}
	// W9 item 7 rebase round, C: beneath the live root, no symlinked directory, a link at the file
	// replaced (or removed), never followed (hostfs.go).
	for i, f := range rec.Files {
		if !f.Existed {
			if err := RemoveHostFile(f.Path); err != nil {
				return fmt.Errorf("update: remove host file %s (the update added it): %w", f.Path, err)
			}
			continue
		}
		if err := WriteHostFile(f.Path, bodies[i], modes[i], f.UID, f.GID); err != nil {
			return fmt.Errorf("update: put host file %s back: %w", f.Path, err)
		}
	}
	return nil
}

func goModeBits(mode uint32) os.FileMode {
	var m os.FileMode
	if mode&0o4000 != 0 {
		m |= os.ModeSetuid
	}
	if mode&0o2000 != 0 {
		m |= os.ModeSetgid
	}
	if mode&0o1000 != 0 {
		m |= os.ModeSticky
	}
	return m
}
