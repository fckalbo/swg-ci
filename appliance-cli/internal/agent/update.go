package agent

// W4-U round 3: System › Updates in the Admin UI. The sidecar streams an update
// file (a POSIX tar of the signed bundle directory) to this root agent, which
// unpacks it with strict member checks into a fresh root-only slot under the
// update root. Verify, apply and rollback reuse the existing paths: the
// `amastan update verify|precheck` CLI (read-only) and the allowlisted
// amastan-priv verbs update-apply / update-rollback, which verify the pinned
// cosign signature again before anything is applied.

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
	"golang.org/x/sys/unix"
)

const (
	// UpdateUploadMaxBytes caps one update file (the whole tar stream). A full
	// Community image set measured about 2.7 GB on the 2026-12 export; 8 GiB
	// leaves room for growth while bounding disk use. Mirrored in
	// sidecar/app/update_upload.py (UPDATE_UPLOAD_MAX_BYTES).
	UpdateUploadMaxBytes int64 = 8 << 30
	// UpdateUploadMaxMembers caps tar entries (files and directories).
	UpdateUploadMaxMembers = 1024
	updateUploadMaxDepth   = 8
	updateUploadMaxName    = 255

	// UpdateLogicalRoot is the update root as the priv verbs and CLI name it.
	UpdateLogicalRoot = "/var/lib/amastan/update"
	updateUploadDir   = "upload"

	updateUploadPath = "/v1/update/upload"

	// updateIncomingDir: `amastan update apply PATH` copies a bundle from outside the
	// update root to incoming/<name> (update.StageBundleAfterVerify).
	updateIncomingDir = "incoming"
	// UpdateSlotMaxAge: an update file or CLI copy nobody installed within a day is
	// removed (SweepUpdateSlots); a new upload replaces the earlier file at once.
	UpdateSlotMaxAge = 24 * time.Hour

	updateUploadDeadline = 2 * time.Hour
	updateVerifyDeadline = 30 * time.Minute
)

var (
	uploadIDRe = regexp.MustCompile(`^[a-f0-9]{32}$`)
	// No leading dot: never "." or "..", every match is a safefs.ValidName.
	incomingNameRe    = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._+-]{0,254}$`)
	memberComponentRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	// PAX keys GNU tar and Python write for plain files; anything else (links,
	// xattrs, sparse maps, vendor keys) is refused.
	allowedPAXKeys = map[string]bool{"path": true, "size": true, "mtime": true, "atime": true, "ctime": true}
)

// UpdateStartedBy is the started_by every update and rollback started through this agent records
// (System › Updates in the Admin UI): fixed by the route, never taken from the request body
// (decodeBody refuses unknown fields). Same value as priv.UpdateStartedByAdminUI.
const UpdateStartedBy = priv.UpdateStartedByAdminUI

// ErrUploadRefused marks an update file the checks refused (HTTP 400).
var ErrUploadRefused = errors.New("update file refused")

func refuseUpload(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUploadRefused, fmt.Sprintf(format, args...))
}

// UploadResult describes a stored update file.
type UploadResult struct {
	UploadID string `json:"upload_id"`
	Path     string `json:"path"`
	Bytes    int64  `json:"bytes"`
	Members  int    `json:"members"`
	At       string `json:"uploaded_at"`
}

// CleanMemberName applies the update-file name rules. It returns the cleaned
// relative name, or skip=true for the archive's own top directory ("." / "./").
func CleanMemberName(raw string, isDir bool) (name string, skip bool, err error) {
	n := raw
	if strings.ContainsAny(n, "\x00\\") {
		return "", false, refuseUpload("member name %q has illegal characters", raw)
	}
	if strings.HasPrefix(n, "/") {
		return "", false, refuseUpload("member %q has an absolute path", raw)
	}
	n = strings.TrimPrefix(n, "./")
	if isDir {
		n = strings.TrimSuffix(n, "/")
	}
	if n == "" || n == "." {
		if isDir {
			return "", true, nil
		}
		return "", false, refuseUpload("member %q has no name", raw)
	}
	if len(n) > updateUploadMaxName {
		return "", false, refuseUpload("member name too long")
	}
	parts := strings.Split(n, "/")
	if len(parts) > updateUploadMaxDepth {
		return "", false, refuseUpload("member %q is nested too deep", raw)
	}
	for _, p := range parts {
		if p == ".." {
			return "", false, refuseUpload("member %q climbs out with ..", raw)
		}
		if p == "" || p == "." || !memberComponentRe.MatchString(p) {
			return "", false, refuseUpload("member name %q is not allowed", raw)
		}
	}
	return n, false, nil
}

// checkHeader refuses everything but plain files and directories in POSIX
// ustar/pax form.
func checkHeader(hdr *tar.Header) error {
	if hdr.Format&(tar.FormatUSTAR|tar.FormatPAX) == 0 {
		return refuseUpload("member %q is not POSIX ustar/pax (GNU or v7 tar is not accepted)", hdr.Name)
	}
	for k := range hdr.PAXRecords {
		if !allowedPAXKeys[k] {
			return refuseUpload("member %q carries an extended header %q", hdr.Name, k)
		}
	}
	switch hdr.Typeflag {
	case tar.TypeReg:
		return nil
	case tar.TypeDir:
		if hdr.Size != 0 {
			return refuseUpload("directory member %q carries %d bytes of data", hdr.Name, hdr.Size)
		}
		return nil
	default:
		return refuseUpload("member %q is not a regular file or directory (links and devices are refused)", hdr.Name)
	}
}

// ExtractUpdateTar unpacks r into dir (an empty root-only directory the caller
// created). Every member is checked before a byte of it is written: POSIX
// ustar/pax only, regular files and directories only, clean relative names, no
// duplicates, count and size caps. Files are created O_EXCL|O_NOFOLLOW, so
// nothing can be redirected outside dir. The archive must carry manifest.json
// and manifest.json.sig at its top. Trailing bytes after the tar end must be zero.
func ExtractUpdateTar(r io.Reader, dir string, maxBytes int64, maxMembers int) (members int, fileBytes int64, err error) {
	tr := tar.NewReader(r)
	seen := map[string]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return members, fileBytes, refuseUpload("not a valid tar file (%v)", err)
		}
		members++
		if members > maxMembers {
			return members, fileBytes, refuseUpload("more than %d members", maxMembers)
		}
		if err := checkHeader(hdr); err != nil {
			return members, fileBytes, err
		}
		isDir := hdr.Typeflag == tar.TypeDir
		name, skip, err := CleanMemberName(hdr.Name, isDir)
		if err != nil {
			return members, fileBytes, err
		}
		if skip {
			continue
		}
		if _, dup := seen[name]; dup {
			return members, fileBytes, refuseUpload("member %q appears twice", name)
		}
		if isDir {
			seen[name] = tar.TypeDir
			if err := mkdirChain(dir, name); err != nil {
				return members, fileBytes, err
			}
			continue
		}
		seen[name] = tar.TypeReg
		if hdr.Size < 0 || hdr.Size > maxBytes-fileBytes {
			return members, fileBytes, refuseUpload("update file is larger than %d bytes", maxBytes)
		}
		if parent := path.Dir(name); parent != "." {
			if err := mkdirChain(dir, parent); err != nil {
				return members, fileBytes, err
			}
		}
		n, err := writeMember(filepath.Join(dir, filepath.FromSlash(name)), tr, hdr.Size)
		fileBytes += n
		if err != nil {
			return members, fileBytes, err
		}
	}
	for _, req := range []string{"manifest.json", "manifest.json.sig"} {
		if seen[req] != tar.TypeReg {
			return members, fileBytes, refuseUpload("%s is missing at the top of the update file", req)
		}
	}
	// Tar pads with zero blocks; anything else after the end is refused.
	if err := requireZeroTail(r); err != nil {
		return members, fileBytes, err
	}
	return members, fileBytes, nil
}

func requireZeroTail(r io.Reader) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return refuseUpload("data after the end of the tar archive")
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return refuseUpload("upload interrupted (%v)", err)
		}
	}
}

// mkdirChain creates rel's components under dir, refusing any component that
// exists as something other than a real directory.
func mkdirChain(dir, rel string) error {
	cur := dir
	for _, p := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		switch {
		case err == nil:
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return refuseUpload("member path %q collides with a file", rel)
			}
		case errors.Is(err, os.ErrNotExist):
			if err := os.Mkdir(cur, 0o700); err != nil {
				return err
			}
		default:
			return err
		}
	}
	return nil
}

func writeMember(dst string, src io.Reader, size int64) (int64, error) {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return 0, refuseUpload("member %q collides with another member", filepath.Base(dst))
		}
		return 0, err
	}
	n, err := io.Copy(f, io.LimitReader(src, size))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, refuseUpload("upload interrupted (%v)", err)
	}
	if n != size {
		return n, refuseUpload("member %q is truncated", filepath.Base(dst))
	}
	return n, nil
}

// realDir makes p a root-only directory, refusing a symlink or a non-directory.
func realDir(p string, mode os.FileMode) error {
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(p, mode); err != nil {
			return err
		}
		return os.Chmod(p, mode)
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a real directory", p)
	}
	return nil
}

// realDirChain checks every component of the absolute path p, from "/" down,
// with Lstat: each must be a real directory, never a symlink (the sidecar's
// _confine_update_path rule). With create, a missing component is made (0755)
// below verified parents; without it, a missing component is an error.
func realDirChain(p string, create bool) error {
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		return fmt.Errorf("%s is not an absolute path", p)
	}
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) && create {
			if err := realDir(cur, 0o755); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s is not a real directory", cur)
		}
	}
	return nil
}

// prepareUploadSlot makes a new empty <root>/upload/<id> (0700). Earlier update
// files are gone already (removeUploadSlots, before free space is measured).
func (s *Server) prepareUploadSlot() (dir, id string, err error) {
	root := filepath.Clean(s.cfg.UpdateRoot)
	// No symlink anywhere above the update root either (grok up-review P2).
	if err := realDirChain(filepath.Dir(root), true); err != nil {
		return "", "", err
	}
	if err := realDir(root, 0o750); err != nil {
		return "", "", err
	}
	up := filepath.Join(root, updateUploadDir)
	if err := realDir(up, 0o700); err != nil {
		return "", "", err
	}
	if err := os.Chmod(up, 0o700); err != nil {
		return "", "", err
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	id = hex.EncodeToString(buf)
	dir = filepath.Join(up, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", "", err
	}
	return dir, id, nil
}

// removeUploadSlots keeps one update file at a time: every earlier upload/<id>
// goes (only real directories named like an upload id; nothing is followed).
// Callers hold the update op.
func (s *Server) removeUploadSlots() error {
	release, err := s.holdIntentExclusive()
	if err != nil {
		return err
	}
	defer release()
	_, err = sweepSlotDir(filepath.Join(filepath.Clean(s.cfg.UpdateRoot), updateUploadDir), uploadIDRe,
		func(time.Time) bool { return true })
	s.mu.Lock()
	s.lastUpload = nil
	s.mu.Unlock()
	return err
}

// errUpdateReading: an update holds the intent lock (it may be reading its update file).
var errUpdateReading = errors.New("an update on this appliance is reading its update file")

// intentLockPath is Config.UpdateIntentLock, else priv.UpdateIntentLock under the live root.
func (s *Server) intentLockPath() string {
	if s.cfg.UpdateIntentLock != "" {
		return filepath.Clean(s.cfg.UpdateIntentLock)
	}
	return priv.PathInRoot(priv.UpdateIntentLock)
}

// holdIntentExclusive takes the update intent lock exclusively without waiting, for as long as
// update files are removed. An update holds it shared from its first step (update.HoldIntent), so
// a slot it reads is never removed, also before it holds the update lock. Held:
// errUpdateReading; cannot be opened or taken: that error (callers refuse, never remove).
func (s *Server) holdIntentExclusive() (release func(), err error) {
	l, err := safefs.OpenLock(s.intentLockPath())
	if err != nil {
		return nil, err
	}
	ok, err := l.TryExclusive()
	if err != nil || !ok {
		_ = l.Close()
		if err == nil {
			err = errUpdateReading
		}
		return nil, err
	}
	return func() { _ = l.Close() }, nil
}

// SweepUpdateSlots removes update files (upload/<id>) and `amastan update` copies
// (incoming/<name>) nobody installed within UpdateSlotMaxAge; an install removes its
// own slot when it ends (update.Apply). It does nothing while an update action runs
// here or an update/rollback runs on the host, or when that cannot be told. It never
// touches the rollback slots (previous/, rollback-point/ and their transients: what a
// rollback restores), state.json or staging/.
func (s *Server) SweepUpdateSlots() (int, error) {
	if s.cfg.UpdateRoot == "" || s.cfg.UpdateBusy == nil {
		return 0, nil
	}
	s.mu.Lock()
	if s.updateOp {
		s.mu.Unlock()
		return 0, nil
	}
	s.updateOp = true
	s.mu.Unlock()
	defer s.endUpdateOp()
	if busy, err := s.cfg.UpdateBusy(); err != nil || busy {
		return 0, err
	}
	release, err := s.holdIntentExclusive()
	if errors.Is(err, errUpdateReading) {
		return 0, nil // an update (maybe before its update lock) reads a slot: next time
	}
	if err != nil {
		return 0, err
	}
	defer release()
	cutoff := s.cfg.Now().Add(-UpdateSlotMaxAge)
	due := func(mtime time.Time) bool { return mtime.Before(cutoff) }
	root := filepath.Clean(s.cfg.UpdateRoot)
	n, uerr := sweepSlotDir(filepath.Join(root, updateUploadDir), uploadIDRe, due)
	m, ierr := sweepSlotDir(filepath.Join(root, updateIncomingDir), incomingNameRe, due)
	n += m
	err = errors.Join(uerr, ierr)
	s.mu.Lock()
	if s.lastUpload != nil {
		if _, _, serr := s.uploadSlot(s.lastUpload.UploadID); serr != nil {
			s.lastUpload = nil
		}
	}
	s.mu.Unlock()
	return n, err
}

// RunUpdateSlotSweeper runs SweepUpdateSlots now and then every interval until ctx ends.
func (s *Server) RunUpdateSlotSweeper(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if n, err := s.SweepUpdateSlots(); err != nil {
			s.cfg.Logf("update cleanup: %v", err)
		} else if n > 0 {
			s.cfg.Logf("update cleanup: removed %d update file(s) not installed within %s", n, UpdateSlotMaxAge)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sweepSlotDir removes the real directories directly in parent whose name matches re
// and whose mtime due() accepts; it returns how many it removed. parent is opened and
// every entry removed without following a symlink (internal/safefs); links, files and
// other names are left alone. A missing parent removes nothing.
func sweepSlotDir(parent string, re *regexp.Regexp, due func(mtime time.Time) bool) (int, error) {
	fd, err := safefs.OpenDir(parent)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("%s: %w", parent, err)
	}
	dir := os.NewFile(uintptr(fd), parent)
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return 0, err
	}
	removed := 0
	var errs []error
	for _, name := range names {
		// Never "." or ".." (Readdirnames drops them; checked anyway), never a name
		// safefs would refuse: such an entry is skipped, it never stops the sweep.
		if name == "." || name == ".." || !safefs.ValidName(name) || !re.MatchString(name) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || !due(time.Unix(st.Mtim.Sec, st.Mtim.Nsec)) {
			continue
		}
		// One slot that cannot be removed is reported and the others still go.
		if err := safefs.RemoveDirBeneath(parent, name); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// uploadSlot resolves an upload id to its host directory and logical path.
func (s *Server) uploadSlot(id string) (dir, logical string, err error) {
	if !uploadIDRe.MatchString(id) {
		return "", "", fmt.Errorf("unknown upload id")
	}
	root := filepath.Clean(s.cfg.UpdateRoot)
	up := filepath.Join(root, updateUploadDir)
	if err := realDirChain(up, false); err != nil {
		return "", "", fmt.Errorf("no uploaded update file")
	}
	dir = filepath.Join(up, id)
	fi, err := os.Lstat(dir)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", "", fmt.Errorf("no uploaded update file with that id; upload it again")
	}
	return dir, UpdateLogicalRoot + "/" + updateUploadDir + "/" + id, nil
}

// beginUpdateOp allows one upload / verify / start at a time and refuses while
// an update or rollback runs on the host.
func (s *Server) beginUpdateOp(w http.ResponseWriter) bool {
	s.mu.Lock()
	if s.updateOp {
		s.mu.Unlock()
		writeDetail(w, http.StatusConflict, "another update action is in progress")
		return false
	}
	s.updateOp = true
	s.mu.Unlock()
	if s.cfg.UpdateBusy != nil {
		busy, err := s.cfg.UpdateBusy()
		if err != nil || busy {
			s.endUpdateOp()
			if err != nil {
				writeDetail(w, http.StatusServiceUnavailable, "cannot tell whether an update is running")
			} else {
				writeDetail(w, http.StatusConflict, "an update or rollback is running on the appliance")
			}
			return false
		}
	}
	return true
}

func (s *Server) endUpdateOp() {
	s.mu.Lock()
	s.updateOp = false
	s.mu.Unlock()
}

func (s *Server) uploadMax() int64 {
	if s.cfg.UpdateUploadMax > 0 {
		return s.cfg.UpdateUploadMax
	}
	return UpdateUploadMaxBytes
}

func (s *Server) updateUpload(w http.ResponseWriter, r *http.Request) {
	if s.cfg.UpdateRoot == "" || s.cfg.UpdateFreeBytes == nil {
		writeDetail(w, http.StatusServiceUnavailable, "update upload unavailable on this appliance")
		return
	}
	max := s.uploadMax()
	switch {
	case r.ContentLength < 0:
		writeDetail(w, http.StatusLengthRequired, "the update file size (Content-Length) is required")
		return
	case r.ContentLength == 0:
		writeDetail(w, http.StatusBadRequest, "empty update file")
		return
	case r.ContentLength > max:
		writeDetail(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("update file is larger than %d bytes", max))
		return
	}
	if !s.beginUpdateOp(w) {
		return
	}
	defer s.endUpdateOp()

	// One update file at a time: the earlier one goes first, so its bytes count as free.
	// Never while an update reads it (intent lock, also before its update lock).
	if err := s.removeUploadSlots(); err != nil {
		s.cfg.Logf("update upload: earlier file: %v", err)
		if errors.Is(err, errUpdateReading) {
			writeDetail(w, http.StatusConflict, "an update or rollback is running on the appliance")
			return
		}
		writeDetail(w, http.StatusServiceUnavailable, "cannot prepare the update folder")
		return
	}
	free, err := s.cfg.UpdateFreeBytes(filepath.Dir(filepath.Clean(s.cfg.UpdateRoot)))
	if err != nil {
		writeDetail(w, http.StatusServiceUnavailable, "cannot measure free disk space")
		return
	}
	need := uint64(r.ContentLength) + uint64(max0(s.cfg.UpdateReserveBytes))
	if free < need {
		writeDetail(w, http.StatusInsufficientStorage, fmt.Sprintf("not enough free disk space: %d bytes free, %d needed (file plus reserve)", free, need))
		return
	}
	// The server's 10 s read timeout is for small JSON calls; a large file needs longer.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(s.cfg.Now().Add(updateUploadDeadline))
	_ = rc.SetWriteDeadline(s.cfg.Now().Add(updateUploadDeadline))

	dir, id, err := s.prepareUploadSlot()
	if err != nil {
		s.cfg.Logf("update upload: slot: %v", err)
		writeDetail(w, http.StatusServiceUnavailable, "cannot prepare the update folder")
		return
	}
	body := &countingReader{r: io.LimitReader(r.Body, r.ContentLength)}
	members, fileBytes, err := ExtractUpdateTar(body, dir, max, UpdateUploadMaxMembers)
	if err == nil && body.n != r.ContentLength {
		// A body shorter than its declared size is a cut-off upload, even when
		// it happens to stop on a tar block boundary.
		err = refuseUpload("upload cut off: %d of %d bytes arrived", body.n, r.ContentLength)
	}
	if err != nil {
		if rerr := safefs.RemoveDirBeneath(filepath.Dir(dir), id); rerr != nil {
			s.cfg.Logf("update upload: remove refused file: %v", rerr)
		}
		s.cfg.Logf("update upload refused: %v", err)
		if errors.Is(err, ErrUploadRefused) {
			writeDetail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeDetail(w, http.StatusServiceUnavailable, "could not store the update file")
		return
	}
	res := UploadResult{
		UploadID: id,
		Path:     UpdateLogicalRoot + "/" + updateUploadDir + "/" + id,
		Bytes:    fileBytes,
		Members:  members,
		At:       s.cfg.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	s.lastUpload = &res
	s.mu.Unlock()
	s.cfg.Logf("update file stored: %s (%d bytes, %d members)", res.Path, fileBytes, members)
	writeJSON(w, http.StatusCreated, res)
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func max0(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

type uploadIDBody struct {
	UploadID string `json:"upload_id"`
}

func (s *Server) updateVerify(w http.ResponseWriter, r *http.Request) {
	var body uploadIDBody
	if err := decodeBody(r, &body); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.cfg.UpdateVerify == nil {
		writeDetail(w, http.StatusServiceUnavailable, "update verify unavailable on this appliance")
		return
	}
	if !s.beginUpdateOp(w) {
		return
	}
	defer s.endUpdateOp()
	_, logical, err := s.uploadSlot(body.UploadID)
	if err != nil {
		writeDetail(w, http.StatusNotFound, err.Error())
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(s.cfg.Now().Add(updateVerifyDeadline))
	out, err := s.cfg.UpdateVerify(logical)
	if err != nil {
		s.cfg.Logf("update verify refused %s: %v", logical, err)
		writeDetail(w, http.StatusConflict, err.Error())
		return
	}
	if out == nil {
		out = map[string]any{}
	}
	out["ok"] = true
	out["upload_id"] = body.UploadID
	s.cfg.Logf("update file verified: %s", logical)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) updateApply(w http.ResponseWriter, r *http.Request) {
	var body uploadIDBody
	if err := decodeBody(r, &body); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.cfg.UpdatePrecheck == nil || s.cfg.UpdateApply == nil {
		writeDetail(w, http.StatusServiceUnavailable, "update apply unavailable on this appliance")
		return
	}
	if !s.beginUpdateOp(w) {
		return
	}
	defer s.endUpdateOp()
	_, logical, err := s.uploadSlot(body.UploadID)
	if err != nil {
		writeDetail(w, http.StatusNotFound, err.Error())
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(s.cfg.Now().Add(updateVerifyDeadline))
	// Same read-only gate as `amastan update precheck`: signature, digests,
	// version, free space and the shared pre-checks. Apply runs them again.
	if err := s.cfg.UpdatePrecheck(logical); err != nil {
		s.cfg.Logf("update apply refused %s: %v", logical, err)
		writeDetail(w, http.StatusConflict, err.Error())
		return
	}
	if err := s.cfg.UpdateApply(logical, UpdateStartedBy); err != nil {
		s.cfg.Logf("update apply did not start %s: %v", logical, err)
		writeDetail(w, http.StatusConflict, err.Error())
		return
	}
	s.cfg.Logf("update apply started from the Admin UI: %s", logical)
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "upload_id": body.UploadID})
}

func (s *Server) updateRollback(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !body.Confirm {
		writeDetail(w, http.StatusBadRequest, "confirm required")
		return
	}
	if s.cfg.UpdateRollback == nil || s.cfg.UpdateStatus == nil {
		writeDetail(w, http.StatusServiceUnavailable, "update rollback unavailable on this appliance")
		return
	}
	if !s.beginUpdateOp(w) {
		return
	}
	defer s.endUpdateOp()
	st, err := s.cfg.UpdateStatus()
	if err != nil {
		writeDetail(w, http.StatusServiceUnavailable, "update status unavailable")
		return
	}
	// A kept slot is what rollback restores; its version may be unknown (the page says so).
	if kept, _ := st["previous_kept"].(bool); !kept {
		writeDetail(w, http.StatusConflict, "no previous version is kept on this appliance; nothing to roll back to")
		return
	}
	// A kept slot that records the version running now (e.g. after a rollback): nothing to do.
	if prev, same := rollbackWouldDoNothing(st); same {
		writeDetail(w, http.StatusConflict, fmt.Sprintf("version %s is kept for rollback and is the version running now; there is nothing to roll back to", prev))
		return
	}
	if err := s.cfg.UpdateRollback(UpdateStartedBy); err != nil {
		s.cfg.Logf("update rollback did not start: %v", err)
		writeDetail(w, http.StatusConflict, err.Error())
		return
	}
	s.cfg.Logf("update rollback started from the Admin UI")
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true})
}

// rollbackWouldDoNothing reads the host status (update.ReadStatus): rollback_available false means
// the kept slot records the installed version. A status without that field (an older host) is
// judged by the two versions when both are known; an unknown version never counts as the same.
func rollbackWouldDoNothing(st map[string]any) (string, bool) {
	prev, _ := st["previous_version"].(string)
	if avail, ok := st["rollback_available"].(bool); ok {
		return prev, !avail
	}
	installed, _ := st["installed_version"].(string)
	norm := func(v string) string { return strings.TrimLeft(strings.TrimSpace(v), "rR") }
	return prev, prev != "" && installed != "" && norm(prev) == norm(installed)
}

func (s *Server) updateStatus(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.UpdateStatus == nil {
		writeDetail(w, http.StatusServiceUnavailable, "update status unavailable on this appliance")
		return
	}
	st, err := s.cfg.UpdateStatus()
	if err != nil {
		s.cfg.Logf("update status: %v", err)
		writeDetail(w, http.StatusServiceUnavailable, "update status unavailable")
		return
	}
	if st == nil {
		st = map[string]any{}
	}
	s.mu.Lock()
	if s.lastUpload != nil {
		if _, _, err := s.uploadSlot(s.lastUpload.UploadID); err == nil {
			st["upload"] = *s.lastUpload
		}
	}
	st["busy"] = s.updateOp
	s.mu.Unlock()
	st["upload_max_bytes"] = s.uploadMax()
	writeJSON(w, http.StatusOK, st)
}

const (
	maxTaskFiles     = 2000
	maxTaskFileBytes = 256 << 10
)

// ReadLatestUpdateTask returns the newest D-3 host task record of kind update
// or rollback in dir (the Long task the Updates page follows), or nil. Symlinks,
// non-regular and oversized files are skipped.
func ReadLatestUpdateTask(dir string) (map[string]any, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var best map[string]any
	bestAt := ""
	for i, e := range entries {
		if i >= maxTaskFiles {
			break
		}
		if !strings.HasSuffix(e.Name(), ".json") || !e.Type().IsRegular() {
			continue
		}
		f, err := os.OpenFile(filepath.Join(dir, e.Name()), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxTaskFileBytes+1))
		_ = f.Close()
		if err != nil || len(raw) > maxTaskFileBytes {
			continue
		}
		var rec map[string]any
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		if k, _ := rec["kind"].(string); k != "update" && k != "rollback" {
			continue
		}
		at, _ := rec["updated_at"].(string)
		if at == "" {
			at, _ = rec["started_at"].(string)
		}
		if best == nil || at > bestAt {
			best, bestAt = rec, at
		}
	}
	return best, nil
}
