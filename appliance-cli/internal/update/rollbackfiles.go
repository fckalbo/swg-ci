package update

// Install-root files in a rollback slot (W4-U rollback correctness).
//
// installConfigAndWasm writes the manifest's config_paths (to /opt/amastan/<path>) and the Wasm
// filter (to /opt/amastan/config/my_wasm_filter.wasm), each with the mode its config_modes entry
// gives (the fresh image's mode for that path). A rollback that put back only release.env
// ran the old images with the new config and Wasm. The rollback point therefore also keeps,
// before anything is installed, every file the update will write:
//
//   point.json  {format, task_id, for_manifest_sha256, created_at, files[], created_dirs[]}
//   files/<n>   the bytes of files[n] when it existed (0600)
//
// files[] lists each install target: existed, and when it did its permission bits, owner, size
// and SHA-256; created_dirs lists the directories under the install root the update will make.
// A restore first checks every kept file against its recorded size and digest (nothing is written
// if one does not match), writes each back (temp file, fsync, owner and mode, digest checked
// again, renameat over the target: a link there is replaced, never followed), removes the files
// the update created and then the directories it made (only when empty), and writes release.env
// last. The install root and every directory under it are opened without following a symlink
// (internal/safefs); a symlink or a non-regular file at a target refuses the snapshot, so the
// update does not start. A slot without point.json (kept before files were) restores release.env
// only.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
	"golang.org/x/sys/unix"
)

const (
	// InstallRootLogical is where installConfigAndWasm writes (under the live root).
	InstallRootLogical = "/opt/amastan"
	wasmLiveRel        = "config/my_wasm_filter.wasm"
	slotPointName      = "point.json"
	slotFilesName      = "files"
	pointFormat        = 1
	maxPointJSONBytes  = 1 << 20
	// installDirMode is for a directory a rollback puts back (restoreKeptFile); an update makes each
	// directory with its config_modes mode (W9 item 7 round 2, Q-MODE).
	installDirMode = 0o750
)

var (
	savedNameRe = regexp.MustCompile(`^[0-9]{1,6}$`)
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// InstallRoot is /opt/amastan under the live root.
func InstallRoot() string { return priv.PathInRoot(InstallRootLogical) }

// installTarget is one file installConfigAndWasm writes.
type installTarget struct {
	Rel    string // under the install root, slash-separated
	SrcRel string // under the staging tree
	Kind   string // "config" | "wasm"
	Name   string // as the manifest names it
}

// installTargets lists the files the manifest installs, in install order (a later one wins when
// two name the same file).
func installTargets(m *Manifest) ([]installTarget, error) {
	var out []installTarget
	for _, raw := range m.ConfigPaths {
		rel := filepath.Clean(raw)
		live := filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) || !safefs.ValidRel(live) {
			return nil, fmt.Errorf("update: bad config path %q", rel)
		}
		out = append(out, installTarget{Rel: live, SrcRel: filepath.ToSlash(filepath.Join("config", rel)), Kind: "config", Name: rel})
	}
	if m.Wasm != nil && strings.TrimSpace(m.Wasm.Path) != "" {
		wasmRel := filepath.Clean(m.Wasm.Path)
		if strings.HasPrefix(wasmRel, "..") || filepath.IsAbs(wasmRel) {
			return nil, fmt.Errorf("update: bad wasm path %q", m.Wasm.Path)
		}
		out = append(out, installTarget{Rel: wasmLiveRel, SrcRel: filepath.ToSlash(wasmRel), Kind: "wasm", Name: m.Wasm.Path})
	}
	return out, nil
}

// pointFile is one install target as the rollback point keeps it.
type pointFile struct {
	Path    string `json:"path"`
	Existed bool   `json:"existed"`
	Saved   string `json:"saved,omitempty"` // files/<saved>
	Mode    uint32 `json:"mode,omitempty"`  // permission bits (0o777 at most)
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
}

type pointManifest struct {
	Format      int         `json:"format"`
	TaskID      string      `json:"task_id,omitempty"`
	ForManifest string      `json:"for_manifest_sha256,omitempty"`
	CreatedAt   string      `json:"created_at"`
	Files       []pointFile `json:"files"`
	CreatedDirs []string    `json:"created_dirs"`
	// W9 UPDATE-ARGV: the stored compose line before the update (nil in a point taken before).
	RuntimeArgv *RuntimeArgv `json:"runtime_argv,omitempty"`
}

// snapshotInstallFiles keeps, in the point directory pointFd, every install target as it is now
// (files/<n> + the returned manifest). A target reached through a symlink, or one that is not a
// regular file, refuses.
func snapshotInstallFiles(pointFd int, targets []installTarget) (*pointManifest, error) {
	pm := &pointManifest{Format: pointFormat, CreatedAt: time.Now().UTC().Format(time.RFC3339), Files: []pointFile{}, CreatedDirs: []string{}}
	filesFd, err := makeRootOnlyDir(pointFd, slotFilesName)
	if err != nil {
		return nil, err
	}
	defer unix.Close(filesFd)
	if len(targets) == 0 {
		return pm, nil
	}
	rootFd, err := safefs.OpenDir(InstallRoot())
	rootMissing := errors.Is(err, unix.ENOENT)
	if err != nil && !rootMissing {
		return nil, fmt.Errorf("update: install root %s: %w", InstallRootLogical, err)
	}
	if !rootMissing {
		defer unix.Close(rootFd)
	}
	seenFile := map[string]bool{}
	seenDir := map[string]bool{}
	addDirs := func(dirs []string) {
		for _, d := range dirs {
			if !seenDir[d] {
				seenDir[d] = true
				pm.CreatedDirs = append(pm.CreatedDirs, d)
			}
		}
	}
	for _, tg := range targets {
		if seenFile[tg.Rel] {
			continue
		}
		seenFile[tg.Rel] = true
		entry := pointFile{Path: tg.Rel}
		dir, leaf := path.Dir(tg.Rel), path.Base(tg.Rel)
		if rootMissing {
			addDirs(dirChain(dir))
			pm.Files = append(pm.Files, entry)
			continue
		}
		dfd, missing, err := safefs.OpenDirAt(rootFd, dir)
		if errors.Is(err, os.ErrNotExist) {
			addDirs(missing)
			pm.Files = append(pm.Files, entry)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("update: %s/%s: %w", InstallRootLogical, tg.Rel, err)
		}
		kept, err := keepFile(dfd, leaf, filesFd, strconv.Itoa(len(pm.Files)), &entry)
		_ = unix.Close(dfd)
		if err != nil {
			return nil, fmt.Errorf("update: keep %s/%s for rollback: %w", InstallRootLogical, tg.Rel, err)
		}
		entry.Existed = kept
		pm.Files = append(pm.Files, entry)
	}
	if err := unix.Fsync(filesFd); err != nil {
		return nil, err
	}
	return pm, nil
}

// keepFile copies the regular file leaf in dfd to filesFd/saved and fills entry; false when
// there is no such file. Anything but a regular file (a symlink included) refuses.
func keepFile(dfd int, leaf string, filesFd int, saved string, entry *pointFile) (bool, error) {
	f, st, err := safefs.OpenFileAt(dfd, leaf)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if errors.Is(err, unix.ELOOP) {
		return false, fmt.Errorf("it is a symlink; refusing to replace it")
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := safefs.CreateFileAt(filesFd, saved, io.TeeReader(f, h), 0o600)
	if err != nil {
		return false, err
	}
	if n != st.Size {
		return false, fmt.Errorf("changed while it was kept (%d of %d bytes)", n, st.Size)
	}
	entry.Saved = saved
	entry.Mode = st.Mode & 0o777
	entry.UID = int(st.Uid)
	entry.GID = int(st.Gid)
	entry.Size = n
	entry.SHA256 = hex.EncodeToString(h.Sum(nil))
	return true, nil
}

// dirChain lists dir and each of its parents under the install root, outermost first ("." none).
func dirChain(dir string) []string {
	if dir == "." || dir == "" {
		return nil
	}
	parts := strings.Split(dir, "/")
	out := make([]string, 0, len(parts))
	for i := range parts {
		out = append(out, strings.Join(parts[:i+1], "/"))
	}
	return out
}

func writePointManifest(pointFd int, pm *pointManifest) error {
	raw, err := json.MarshalIndent(pm, "", "  ")
	if err != nil {
		return err
	}
	_, err = safefs.CreateFileAt(pointFd, slotPointName, bytes.NewReader(raw), 0o600)
	return err
}

// readPointManifest reads and checks <slot>/point.json; nil, nil when the slot has none.
func readPointManifest(slot string) (*pointManifest, error) {
	raw, err := readCappedUnder(Root(), slot+"/"+slotPointName, maxPointJSONBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var pm pointManifest
	if err := dec.Decode(&pm); err != nil {
		return nil, fmt.Errorf("update: %s/%s: %w", slot, slotPointName, err)
	}
	if pm.Format != pointFormat {
		return nil, fmt.Errorf("update: %s/%s: format %d is not %d", slot, slotPointName, pm.Format, pointFormat)
	}
	seen := map[string]bool{}
	for _, f := range pm.Files {
		ok := safefs.ValidRel(f.Path) && !seen[f.Path] && f.Mode <= 0o777 && f.UID >= 0 && f.GID >= 0 && f.Size >= 0
		if f.Existed {
			ok = ok && savedNameRe.MatchString(f.Saved) && sha256HexRe.MatchString(f.SHA256)
		} else {
			ok = ok && f.Saved == "" && f.SHA256 == ""
		}
		if !ok {
			return nil, fmt.Errorf("update: %s/%s: bad file entry %q", slot, slotPointName, f.Path)
		}
		seen[f.Path] = true
	}
	for _, d := range pm.CreatedDirs {
		if !safefs.ValidRel(d) {
			return nil, fmt.Errorf("update: %s/%s: bad directory entry %q", slot, slotPointName, d)
		}
	}
	return &pm, nil
}

// checkSavedFile reads <slot>/files/<saved> once and checks its size and SHA-256.
func checkSavedFile(slot string, f pointFile) error {
	in, err := openUntrustedUnder(Root(), slot+"/"+slotFilesName+"/"+f.Saved)
	if err != nil {
		return fmt.Errorf("update: rollback copy of %s: %w", f.Path, err)
	}
	defer in.Close()
	h := sha256.New()
	n, err := io.Copy(h, in)
	if err != nil {
		return fmt.Errorf("update: rollback copy of %s: %w", f.Path, err)
	}
	if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fmt.Errorf("update: rollback copy of %s does not match its recorded size and SHA-256; nothing restored", f.Path)
	}
	return nil
}

// restoreInstallFiles puts the install-root files a slot keeps back in place (file comment).
func restoreInstallFiles(slot string, pm *pointManifest) error {
	need := false
	for _, f := range pm.Files {
		if f.Existed {
			need = true
			if err := checkSavedFile(slot, f); err != nil {
				return err
			}
		}
	}
	root := InstallRoot()
	rootFd, err := safefs.OpenDir(root)
	if errors.Is(err, unix.ENOENT) {
		if !need {
			return nil // nothing kept, and nothing the update made can be there
		}
		if err := os.MkdirAll(root, 0o755); err != nil {
			return err
		}
		rootFd, err = safefs.OpenDir(root)
	}
	if err != nil {
		return fmt.Errorf("update: install root %s: %w", InstallRootLogical, err)
	}
	defer unix.Close(rootFd)

	for _, f := range pm.Files {
		if !f.Existed {
			continue
		}
		if err := restoreKeptFile(rootFd, slot, f); err != nil {
			return fmt.Errorf("update: restore %s/%s: %w", InstallRootLogical, f.Path, err)
		}
	}
	for _, f := range pm.Files {
		if f.Existed {
			continue
		}
		if err := removeCreatedFile(rootFd, f.Path); err != nil {
			return fmt.Errorf("update: remove %s/%s (the update made it): %w", InstallRootLogical, f.Path, err)
		}
	}
	for i := len(pm.CreatedDirs) - 1; i >= 0; i-- {
		if err := safefs.RemoveEmptyDirAt(rootFd, pm.CreatedDirs[i]); err != nil {
			return fmt.Errorf("update: remove %s/%s (the update made it): %w", InstallRootLogical, pm.CreatedDirs[i], err)
		}
	}
	return unix.Fsync(rootFd)
}

func restoreKeptFile(rootFd int, slot string, f pointFile) error {
	dfd, _, err := safefs.MkdirAllAt(rootFd, path.Dir(f.Path), installDirMode)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	in, err := openUntrustedUnder(Root(), slot+"/"+slotFilesName+"/"+f.Saved)
	if err != nil {
		return err
	}
	defer in.Close()
	h := sha256.New()
	return safefs.ReplaceFileAt(dfd, path.Base(f.Path), io.TeeReader(in, h), f.Mode, f.UID, f.GID, func() error {
		if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
			return fmt.Errorf("rollback copy changed while it was restored")
		}
		return nil
	})
}

// removeCreatedFile removes a file the update created (a link there is unlinked, not followed).
// A directory at that path is not something the update made and stays.
func removeCreatedFile(rootFd int, rel string) error {
	dfd, _, err := safefs.OpenDirAt(rootFd, path.Dir(rel))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	st, err := safefs.Lstat(dfd, path.Base(rel))
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		cleanupf("%s/%s is a directory the update did not make; left as it is", InstallRootLogical, rel)
		return nil
	}
	return safefs.RemoveFileAt(dfd, path.Base(rel))
}
