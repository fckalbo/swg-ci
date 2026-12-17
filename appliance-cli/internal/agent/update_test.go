package agent

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
)

type tarEntry struct {
	name     string
	typ      byte
	body     string
	link     string
	format   tar.Format
	paxExtra map[string]string
}

func buildTar(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Linkname: e.link, Format: e.format}
		if hdr.Format == tar.FormatUnknown {
			hdr.Format = tar.FormatUSTAR
		}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if typ == tar.TypeDir {
			hdr.Mode = 0o755
		}
		if e.paxExtra != nil {
			hdr.PAXRecords = e.paxExtra
			hdr.Format = tar.FormatPAX
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %q: %v", e.name, err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func goodEntries() []tarEntry {
	return []tarEntry{
		{name: "./", typ: tar.TypeDir},
		{name: "./manifest.json", body: `{"release_version":"r1.1.1"}`},
		{name: "./manifest.json.sig", body: "sig"},
		{name: "./images/", typ: tar.TypeDir},
		{name: "./images/amastan_sidecar_abc.tar.zst", body: "image-bytes"},
		{name: "sbom/cyclonedx.json", body: "{}"},
	}
}

type updFixture struct {
	srv       *Server
	h         http.Handler
	root      string
	free      uint64
	busy      bool
	verified  []string
	prechecks []string
	applied   []string
	rollbacks int
	startedBy []string
	precheck  error
	status    map[string]any
}

func newUpdFixture(t *testing.T) *updFixture {
	t.Helper()
	f := &updFixture{root: filepath.Join(t.TempDir(), "var", "lib", "amastan", "update"), free: 1 << 40,
		status: map[string]any{"phase": "idle", "previous_kept": true, "previous_version": "r1.1.0"}}
	f.srv = New(Config{
		Token:              testToken,
		Now:                func() time.Time { return testNow },
		UpdateRoot:         f.root,
		UpdateIntentLock:   filepath.Join(t.TempDir(), "run", "amastan", "update-intent.lock"),
		UpdateReserveBytes: 1024,
		UpdateFreeBytes:    func(string) (uint64, error) { return f.free, nil },
		UpdateBusy:         func() (bool, error) { return f.busy, nil },
		UpdateVerify: func(p string) (map[string]any, error) {
			f.verified = append(f.verified, p)
			return map[string]any{"release_version": "r1.1.1"}, nil
		},
		UpdatePrecheck: func(p string) error { f.prechecks = append(f.prechecks, p); return f.precheck },
		UpdateApply: func(p, who string) error {
			f.applied = append(f.applied, p)
			f.startedBy = append(f.startedBy, who)
			return nil
		},
		UpdateRollback: func(who string) error {
			f.rollbacks++
			f.startedBy = append(f.startedBy, who)
			return nil
		},
		UpdateStatus: func() (map[string]any, error) { return f.status, nil },
	})
	f.h = f.srv.Handler()
	return f
}

func (f *updFixture) upload(t *testing.T, body []byte, contentLength int64) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/update/upload", bytes.NewReader(body))
	req.Header.Set(TokenHeader, testToken)
	req.ContentLength = contentLength
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (f *updFixture) do(t *testing.T, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set(TokenHeader, testToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// uploadSlots lists what is left under <root>/upload (refusals must leave nothing).
func (f *updFixture) uploadSlots(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(f.root, "upload"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestUpdateUploadStoresConfinedSlot(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	code, out := f.upload(t, body, int64(len(body)))
	if code != http.StatusCreated {
		t.Fatalf("upload: %d %v", code, out)
	}
	id, _ := out["upload_id"].(string)
	if !uploadIDRe.MatchString(id) {
		t.Fatalf("upload id %q", id)
	}
	if out["path"] != "/var/lib/amastan/update/upload/"+id {
		t.Fatalf("logical path %v", out["path"])
	}
	dir := filepath.Join(f.root, "upload", id)
	for rel, want := range map[string]string{
		"manifest.json":                      `{"release_version":"r1.1.1"}`,
		"manifest.json.sig":                  "sig",
		"images/amastan_sidecar_abc.tar.zst": "image-bytes",
		"sbom/cyclonedx.json":                "{}",
	} {
		got, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil || string(got) != want {
			t.Fatalf("%s: %q %v", rel, got, err)
		}
	}
	for _, p := range []string{filepath.Join(f.root, "upload"), dir} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %v %v", p, fi.Mode(), err)
		}
	}
	// One slot: a second upload replaces the first.
	code, out2 := f.upload(t, body, int64(len(body)))
	if code != http.StatusCreated {
		t.Fatalf("second upload: %d %v", code, out2)
	}
	if slots := f.uploadSlots(t); len(slots) != 1 || slots[0] != out2["upload_id"] {
		t.Fatalf("slots after second upload: %v", slots)
	}
	code, st := f.do(t, http.MethodGet, "/v1/update/status", "")
	up, _ := st["upload"].(map[string]any)
	if code != 200 || up == nil || up["upload_id"] != out2["upload_id"] {
		t.Fatalf("status: %d %v", code, st)
	}
}

func TestUpdateUploadRefusesUnsafeTar(t *testing.T) {
	base := goodEntries()
	with := func(extra ...tarEntry) []tarEntry { return append(append([]tarEntry{}, base...), extra...) }
	cases := map[string][]tarEntry{
		"absolute path":    with(tarEntry{name: "/etc/passwd", body: "x"}),
		"dot-dot":          with(tarEntry{name: "images/../../escape", body: "x"}),
		"dot-dot leading":  with(tarEntry{name: "../escape", body: "x"}),
		"symlink":          with(tarEntry{name: "images/link", typ: tar.TypeSymlink, link: "/etc/shadow"}),
		"hard link":        with(tarEntry{name: "images/hard", typ: tar.TypeLink, link: "manifest.json"}),
		"char device":      with(tarEntry{name: "images/dev", typ: tar.TypeChar}),
		"block device":     with(tarEntry{name: "images/blk", typ: tar.TypeBlock}),
		"fifo":             with(tarEntry{name: "images/fifo", typ: tar.TypeFifo}),
		"gnu format":       with(tarEntry{name: "images/gnu.bin", body: "x", format: tar.FormatGNU}),
		"pax xattr":        with(tarEntry{name: "images/x.bin", body: "x", paxExtra: map[string]string{"SCHILY.xattr.user.a": "b"}}),
		"duplicate member": with(tarEntry{name: "manifest.json", body: "again"}),
		"odd characters":   with(tarEntry{name: "images/a b.tar", body: "x"}),
		"backslash":        with(tarEntry{name: `images\evil`, body: "x"}),
		"missing manifest": {{name: "manifest.json.sig", body: "sig"}},
		"missing sig":      {{name: "manifest.json", body: "{}"}},
		"too deep":         with(tarEntry{name: "a/b/c/d/e/f/g/h/i.bin", body: "x"}),
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			f := newUpdFixture(t)
			body := buildTar(t, entries)
			code, out := f.upload(t, body, int64(len(body)))
			if code != http.StatusBadRequest {
				t.Fatalf("%s: got %d %v, want 400", name, code, out)
			}
			if slots := f.uploadSlots(t); len(slots) != 0 {
				t.Fatalf("%s: refused upload left %v behind", name, slots)
			}
			if _, err := os.Lstat("/etc/escape"); err == nil {
				t.Fatal("escaped")
			}
		})
	}
}

func TestUpdateUploadRefusesTrailingDataAndGarbage(t *testing.T) {
	f := newUpdFixture(t)
	body := append(buildTar(t, goodEntries()), []byte("not zero padding")...)
	if code, out := f.upload(t, body, int64(len(body))); code != http.StatusBadRequest {
		t.Fatalf("trailing data: %d %v", code, out)
	}
	garbage := bytes.Repeat([]byte("A"), 4096)
	if code, out := f.upload(t, garbage, int64(len(garbage))); code != http.StatusBadRequest {
		t.Fatalf("garbage: %d %v", code, out)
	}
	// Body shorter than the declared length: refused, nothing kept.
	good := buildTar(t, goodEntries())
	if code, out := f.upload(t, good[:len(good)/2], int64(len(good))); code != http.StatusBadRequest {
		t.Fatalf("short body: %d %v", code, out)
	}
	if slots := f.uploadSlots(t); len(slots) != 0 {
		t.Fatalf("left behind: %v", slots)
	}
}

func TestUpdateUploadSizeAndCountCaps(t *testing.T) {
	f := newUpdFixture(t)
	f.srv.cfg.UpdateUploadMax = 8 << 10
	big := buildTar(t, append(goodEntries(), tarEntry{name: "images/big.bin", body: strings.Repeat("x", 9<<10)}))
	if code, out := f.upload(t, big, int64(len(big))); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("declared size over cap: %d %v", code, out)
	}
	if code, out := f.upload(t, []byte("x"), -1); code != http.StatusLengthRequired {
		t.Fatalf("no length: %d %v", code, out)
	}
	if code, _ := f.upload(t, nil, 0); code != http.StatusBadRequest {
		t.Fatalf("empty: %d", code)
	}
	// A member that claims more than the cap is refused before it is written.
	n, _, err := ExtractUpdateTar(bytes.NewReader(big), t.TempDir(), 8<<10, UpdateUploadMaxMembers)
	if !errors.Is(err, ErrUploadRefused) {
		t.Fatalf("member over cap: n=%d err=%v", n, err)
	}
	var many []tarEntry
	many = append(many, goodEntries()...)
	for i := 0; i < 20; i++ {
		many = append(many, tarEntry{name: "images/f" + string(rune('a'+i)) + ".bin", body: "x"})
	}
	if _, _, err := ExtractUpdateTar(bytes.NewReader(buildTar(t, many)), t.TempDir(), 1<<20, 10); !errors.Is(err, ErrUploadRefused) {
		t.Fatalf("member count cap: %v", err)
	}
}

func TestUpdateUploadDiskSpaceBusyAndToken(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	f.free = uint64(len(body)) // file fits but the reserve does not
	if code, out := f.upload(t, body, int64(len(body))); code != http.StatusInsufficientStorage {
		t.Fatalf("disk: %d %v", code, out)
	}
	f.free = 1 << 40
	f.busy = true
	if code, out := f.upload(t, body, int64(len(body))); code != http.StatusConflict {
		t.Fatalf("busy: %d %v", code, out)
	}
	f.busy = false
	req := httptest.NewRequest(http.MethodPost, "/v1/update/upload", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}
	if slots := f.uploadSlots(t); len(slots) != 0 {
		t.Fatalf("left behind: %v", slots)
	}
	// Other routes keep the small JSON body cap.
	if code, _ := f.do(t, http.MethodPost, "/v1/update/verify", `{"upload_id":"`+strings.Repeat("a", 20<<10)+`"}`); code != http.StatusBadRequest {
		t.Fatalf("verify body cap: %d", code)
	}
}

func TestUpdateUploadRefusesSymlinkedUploadDir(t *testing.T) {
	f := newUpdFixture(t)
	outside := t.TempDir()
	if err := os.MkdirAll(f.root, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(f.root, "upload")); err != nil {
		t.Fatal(err)
	}
	body := buildTar(t, goodEntries())
	if code, out := f.upload(t, body, int64(len(body))); code != http.StatusServiceUnavailable {
		t.Fatalf("symlinked upload dir: %d %v", code, out)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("wrote through the symlink: %v", ents)
	}
}

// grok up-review P2: a symlink above the update root redirects every slot; refuse it.
func TestUpdateUploadRefusesSymlinkedParentOfRoot(t *testing.T) {
	f := newUpdFixture(t)
	outside := t.TempDir()
	amastan := filepath.Dir(f.root) // .../var/lib/amastan
	if err := os.MkdirAll(filepath.Dir(amastan), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, amastan); err != nil {
		t.Fatal(err)
	}
	body := buildTar(t, goodEntries())
	if code, out := f.upload(t, body, int64(len(body))); code != http.StatusServiceUnavailable {
		t.Fatalf("symlinked parent of the update root: %d %v", code, out)
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("wrote through the parent symlink: %v", ents)
	}
}

func TestUpdateSlotRefusesAParentSwappedForASymlink(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	code, out := f.upload(t, body, int64(len(body)))
	if code != http.StatusCreated {
		t.Fatalf("upload: %d %v", code, out)
	}
	id := out["upload_id"].(string)
	amastan := filepath.Dir(f.root)
	if err := os.Rename(amastan, amastan+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(amastan+".real", amastan); err != nil {
		t.Fatal(err)
	}
	if code, v := f.do(t, http.MethodPost, "/v1/update/verify", `{"upload_id":"`+id+`"}`); code != http.StatusNotFound || len(f.verified) != 0 {
		t.Fatalf("verify through a swapped parent: %d %v %v", code, v, f.verified)
	}
}

// grok up-review P4: a directory member with data is refused (the sidecar refuses it too).
func TestUpdateUploadRefusesDirectoryMemberWithData(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range goodEntries() {
		hdr := &tar.Header{Name: e.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(e.body)), Format: tar.FormatUSTAR}
		if e.typ == tar.TypeDir {
			hdr = &tar.Header{Name: e.name, Typeflag: tar.TypeDir, Mode: 0o755, Format: tar.FormatUSTAR}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	// Go's writer records the size but writes no data for a directory; GNU tar would read 512 bytes.
	if err := tw.WriteHeader(&tar.Header{Name: "data/", Typeflag: tar.TypeDir, Mode: 0o755, Size: 512, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	f := newUpdFixture(t)
	body := buf.Bytes()
	code, out := f.upload(t, body, int64(len(body)))
	if detail, _ := out["detail"].(string); code != http.StatusBadRequest || !strings.Contains(detail, "directory member") {
		t.Fatalf("directory member with data: %d %v", code, out)
	}
	if slots := f.uploadSlots(t); len(slots) != 0 {
		t.Fatalf("refused upload left %v behind", slots)
	}
}

func TestUpdateVerifyApplyRollback(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	_, out := f.upload(t, body, int64(len(body)))
	id := out["upload_id"].(string)
	logical := "/var/lib/amastan/update/upload/" + id

	if code, _ := f.do(t, http.MethodPost, "/v1/update/verify", `{"upload_id":"../../etc"}`); code != http.StatusNotFound {
		t.Fatalf("bad id: %d", code)
	}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/verify", `{"upload_id":"`+strings.Repeat("b", 32)+`"}`); code != http.StatusNotFound {
		t.Fatalf("unknown id: %d", code)
	}
	code, v := f.do(t, http.MethodPost, "/v1/update/verify", `{"upload_id":"`+id+`"}`)
	if code != 200 || v["ok"] != true || len(f.verified) != 1 || f.verified[0] != logical {
		t.Fatalf("verify: %d %v %v", code, v, f.verified)
	}

	f.precheck = errors.New("update: signature verification failed")
	code, a := f.do(t, http.MethodPost, "/v1/update/apply", `{"upload_id":"`+id+`"}`)
	if code != http.StatusConflict || len(f.applied) != 0 || !strings.Contains(a["detail"].(string), "signature") {
		t.Fatalf("refused precheck must not apply: %d %v %v", code, a, f.applied)
	}
	f.precheck = nil
	code, _ = f.do(t, http.MethodPost, "/v1/update/apply", `{"upload_id":"`+id+`"}`)
	if code != http.StatusAccepted || len(f.applied) != 1 || f.applied[0] != logical || f.prechecks[len(f.prechecks)-1] != logical {
		t.Fatalf("apply: %d %v", code, f.applied)
	}

	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":false}`); code != http.StatusBadRequest || f.rollbacks != 0 {
		t.Fatalf("rollback without confirm: %d", code)
	}
	f.status = map[string]any{"phase": "idle", "previous_kept": false}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusConflict || f.rollbacks != 0 {
		t.Fatalf("rollback without previous: %d", code)
	}
	f.status = map[string]any{"phase": "done", "previous_kept": true, "previous_version": "r1.1.0"}
	f.busy = true
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusConflict || f.rollbacks != 0 {
		t.Fatalf("rollback while busy: %d", code)
	}
	f.busy = false
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusAccepted || f.rollbacks != 1 {
		t.Fatalf("rollback: %d", code)
	}
}

func TestUpdateRoutesUnavailableWithoutHostWiring(t *testing.T) {
	h := New(Config{Token: testToken}).Handler()
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "/v1/update/status", ""},
		{http.MethodPost, "/v1/update/upload", "x"},
		{http.MethodPost, "/v1/update/verify", `{"upload_id":"` + strings.Repeat("a", 32) + `"}`},
		{http.MethodPost, "/v1/update/apply", `{"upload_id":"` + strings.Repeat("a", 32) + `"}`},
		{http.MethodPost, "/v1/update/rollback", `{"confirm":true}`},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set(TokenHeader, testToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s: %d", c.method, c.path, rec.Code)
		}
	}
}

func TestReadLatestUpdateTask(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write("a.json", `{"id":"a","kind":"update","updated_at":"2026-12-16T10:00:00Z"}`)
	write("b.json", `{"id":"b","kind":"rollback","updated_at":"2026-12-16T11:00:00Z"}`)
	write("c.json", `{"id":"c","kind":"backup","updated_at":"2026-12-16T12:00:00Z"}`)
	write("bad.json", `not json`)
	target := filepath.Join(t.TempDir(), "evil.json")
	if err := os.WriteFile(target, []byte(`{"id":"evil","kind":"update","updated_at":"2099-01-01T00:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "evil.json")); err != nil {
		t.Fatal(err)
	}
	rec, err := ReadLatestUpdateTask(dir)
	if err != nil || rec == nil || rec["id"] != "b" {
		t.Fatalf("latest: %v %v", rec, err)
	}
	if rec, err := ReadLatestUpdateTask(filepath.Join(dir, "missing")); err != nil || rec != nil {
		t.Fatalf("missing dir: %v %v", rec, err)
	}
}

func TestCleanMemberName(t *testing.T) {
	ok := map[string]string{"./manifest.json": "manifest.json", "images/a-b_c.1.tar.zst": "images/a-b_c.1.tar.zst"}
	for in, want := range ok {
		got, skip, err := CleanMemberName(in, false)
		if err != nil || skip || got != want {
			t.Fatalf("%q -> %q %v %v", in, got, skip, err)
		}
	}
	if _, skip, err := CleanMemberName("./", true); err != nil || !skip {
		t.Fatalf("top dir must be skipped: %v %v", skip, err)
	}
	for _, bad := range []string{"", ".", "/x", "a/../b", "..", "a//b", "a/./b", "a\x00b", `a\b`, "a b", "a:b", strings.Repeat("a", 300)} {
		if _, _, err := CleanMemberName(bad, false); !errors.Is(err, ErrUploadRefused) {
			t.Fatalf("%q must be refused, got %v", bad, err)
		}
	}
}

// W4-U r3 follow-up 2: an update or rollback started from System › Updates records started_by
// "admin-ui". The agent route fixes the value; the sidecar cannot send one (unknown body fields
// are refused before anything starts).
func TestUpdateStartedByIsFixedByTheAgentRoute(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	_, out := f.upload(t, body, int64(len(body)))
	id := out["upload_id"].(string)

	if code, _ := f.do(t, http.MethodPost, "/v1/update/apply", `{"upload_id":"`+id+`","started_by":"console"}`); code != http.StatusBadRequest {
		t.Fatalf("apply with a started_by field: %d, want 400", code)
	}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true,"started_by":"sara.l"}`); code != http.StatusBadRequest {
		t.Fatalf("rollback with a started_by field: %d, want 400", code)
	}
	if len(f.applied) != 0 || f.rollbacks != 0 {
		t.Fatalf("a refused body started something: applied=%v rollbacks=%d", f.applied, f.rollbacks)
	}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/apply", `{"upload_id":"`+id+`"}`); code != http.StatusAccepted {
		t.Fatalf("apply: %d", code)
	}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusAccepted {
		t.Fatalf("rollback: %d", code)
	}
	if len(f.startedBy) != 2 || f.startedBy[0] != "admin-ui" || f.startedBy[1] != "admin-ui" {
		t.Fatalf("started_by passed to the host: %v, want [admin-ui admin-ui]", f.startedBy)
	}
}

// W4-U r3 follow-up 3: rollback follows the kept slot, not a non-empty version string. A slot whose
// version cannot be read can still be rolled back (the page shows the version as unknown); a
// version without a kept slot cannot.
func TestUpdateRollbackFollowsTheKeptSlot(t *testing.T) {
	f := newUpdFixture(t)
	f.status = map[string]any{"phase": "done", "previous_kept": true}
	if code, out := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusAccepted || f.rollbacks != 1 {
		t.Fatalf("kept slot, unknown version: %d %v", code, out)
	}
	f.status = map[string]any{"phase": "done", "previous_kept": false, "previous_version": "r1.1.0"}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusConflict || f.rollbacks != 1 {
		t.Fatalf("no kept slot: %d", code)
	}
}

// W4-U r3 follow-up 4: one update file at a time, and the earlier one is removed before free
// space is measured, so its bytes count as free (it used to be measured first: a second upload of
// a large file was refused for space the replaced file was about to give back).
func TestUpdateUploadFreesTheEarlierFileBeforeMeasuring(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	code, first := f.upload(t, body, int64(len(body)))
	if code != http.StatusCreated {
		t.Fatalf("first upload: %d %v", code, first)
	}
	firstDir := filepath.Join(f.root, "upload", first["upload_id"].(string))
	need := uint64(len(body)) + 1024 // file + the fixture's reserve
	f.srv.cfg.UpdateFreeBytes = func(string) (uint64, error) {
		if _, err := os.Lstat(firstDir); err == nil {
			return need - 1, nil // the earlier file still holds the space
		}
		return need, nil
	}
	code, second := f.upload(t, body, int64(len(body)))
	if code != http.StatusCreated {
		t.Fatalf("second upload: %d %v (earlier file still counted as used)", code, second)
	}
	if slots := f.uploadSlots(t); len(slots) != 1 || slots[0] != second["upload_id"] {
		t.Fatalf("slots: %v", slots)
	}
}

func backdate(t *testing.T, p string, at time.Time) {
	t.Helper()
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
}

// Abandoned update files (upload/<id>) and CLI copies (incoming/<name>) older than a day are
// removed when no update runs; fresh ones, previous/ (rollback), staging/, state.json, other
// names and links stay, and nothing is followed.
func TestSweepUpdateSlotsRemovesOnlyAbandonedSlots(t *testing.T) {
	f := newUpdFixture(t)
	old := testNow.Add(-UpdateSlotMaxAge - time.Hour)
	fresh := testNow.Add(-time.Hour)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	mk := func(rel string, at time.Time) string {
		p := filepath.Join(f.root, rel)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "manifest.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		backdate(t, p, at)
		return p
	}
	oldUpload := mk("upload/"+strings.Repeat("a", 32), old)
	freshUpload := mk("upload/"+strings.Repeat("b", 32), fresh)
	notAnID := mk("upload/not-an-upload", old)
	oldCopy := mk("incoming/bundle-r1.1.1", old)
	freshCopy := mk("incoming/bundle-r1.1.2", fresh)
	previous := mk("previous", old)
	staging := mk("staging/0123456789ab", old)
	link := filepath.Join(f.root, "upload", strings.Repeat("c", 32))
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.root, "state.json"), []byte(`{"phase":"done"}`), 0o640); err != nil {
		t.Fatal(err)
	}

	f.busy = true
	if n, err := f.srv.SweepUpdateSlots(); err != nil || n != 0 {
		t.Fatalf("sweep while an update runs: n=%d err=%v", n, err)
	}
	if _, err := os.Lstat(oldUpload); err != nil {
		t.Fatalf("swept while busy: %v", err)
	}
	f.busy = false
	n, err := f.srv.SweepUpdateSlots()
	if err != nil || n != 2 {
		t.Fatalf("sweep: n=%d err=%v", n, err)
	}
	for _, p := range []string{oldUpload, oldCopy} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s must be removed: %v", p, err)
		}
	}
	for _, p := range []string{freshUpload, notAnID, freshCopy, previous, staging, link,
		filepath.Join(f.root, "state.json"), filepath.Join(outside, "keep.txt")} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("%s must stay: %v", p, err)
		}
	}
}

// grok review P2: an update holds the intent lock shared from its first step (update.HoldIntent),
// before it takes the update lock. While it does, neither the sweep nor a new upload removes an
// update file; once it ends they do.
func TestUpdateSlotsWaitForAnUpdateHoldingTheIntent(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	_, out := f.upload(t, body, int64(len(body)))
	slot := filepath.Join(f.root, "upload", out["upload_id"].(string))
	backdate(t, slot, testNow.Add(-UpdateSlotMaxAge-time.Hour))

	l, err := safefs.OpenLock(f.srv.cfg.UpdateIntentLock)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Shared(time.Second); err != nil {
		t.Fatal(err)
	}
	if n, err := f.srv.SweepUpdateSlots(); err != nil || n != 0 {
		t.Fatalf("sweep during an update: n=%d err=%v", n, err)
	}
	if code, out := f.upload(t, body, int64(len(body))); code != http.StatusConflict {
		t.Fatalf("upload during an update: %d %v, want 409", code, out)
	}
	if _, err := os.Lstat(slot); err != nil {
		t.Fatalf("the update's slot was removed: %v", err)
	}
	_ = l.Close()
	if n, err := f.srv.SweepUpdateSlots(); err != nil || n != 1 {
		t.Fatalf("sweep after the update: n=%d err=%v", n, err)
	}
}

// The intent lock that cannot be opened (its directory is a link) refuses: nothing is removed.
func TestUpdateSlotRemovalFailsClosedWithoutTheIntentLock(t *testing.T) {
	f := newUpdFixture(t)
	body := buildTar(t, goodEntries())
	_, out := f.upload(t, body, int64(len(body)))
	slot := filepath.Join(f.root, "upload", out["upload_id"].(string))
	backdate(t, slot, testNow.Add(-UpdateSlotMaxAge-time.Hour))
	runDir := filepath.Dir(f.srv.cfg.UpdateIntentLock)
	if err := os.RemoveAll(runDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), runDir); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.SweepUpdateSlots(); err == nil {
		t.Fatal("sweep without a usable intent lock must report an error")
	}
	if code, _ := f.upload(t, body, int64(len(body))); code != http.StatusServiceUnavailable {
		t.Fatalf("upload without a usable intent lock: %d, want 503", code)
	}
	if _, err := os.Lstat(slot); err != nil {
		t.Fatalf("removed without the intent lock: %v", err)
	}
}

// grok review P4: one slot that cannot be removed (here nested deeper than safefs allows) is
// reported, and every other abandoned slot is still removed.
func TestSweepGoesOnPastASlotItCannotRemove(t *testing.T) {
	f := newUpdFixture(t)
	old := testNow.Add(-UpdateSlotMaxAge - time.Hour)
	var good []string
	for _, c := range []string{"a", "b", "d", "e", "f"} {
		p := filepath.Join(f.root, "upload", strings.Repeat(c, 32))
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		backdate(t, p, old)
		good = append(good, p)
	}
	// The bad slot is an upload, so it comes before every incoming/ copy.
	bad := filepath.Join(f.root, "upload", strings.Repeat("c", 32))
	deep := bad
	for i := 0; i < 40; i++ {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	backdate(t, bad, old)
	for _, c := range []string{"x1", "x2", "x3"} {
		p := filepath.Join(f.root, "incoming", c)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		backdate(t, p, old)
		good = append(good, p)
	}
	n, err := f.srv.SweepUpdateSlots()
	if err == nil {
		t.Fatal("the slot that could not be removed must be reported")
	}
	if n != len(good) {
		t.Fatalf("removed %d of %d removable slots (err=%v)", n, len(good), err)
	}
	for _, p := range good {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s must be removed: %v", p, err)
		}
	}
}

// grok review P4: incoming/<name> never matches "." or ".." (or another name safefs refuses).
func TestIncomingNamePatternNeverMatchesADotName(t *testing.T) {
	for _, bad := range []string{".", "..", ".bundle", "...", "a/b", ""} {
		if incomingNameRe.MatchString(bad) {
			t.Fatalf("incomingNameRe matches %q", bad)
		}
	}
	for _, good := range []string{"bundle", "amastan-update-lite-r1.1.1", "amastan-update-lite-r1.1.0+1.d", "a..b", "_x"} {
		if !incomingNameRe.MatchString(good) || !safefs.ValidName(good) {
			t.Fatalf("incomingNameRe refuses %q", good)
		}
	}
}

// W4-U rollback slots: a kept slot that records the version running now (after a rollback from it,
// or an old previous/ = installed) is refused with 409 and a clear reason; nothing starts. A kept
// slot with an unknown version, or one the host says is available, still rolls back.
func TestUpdateRollbackRefusesTheVersionRunningNow(t *testing.T) {
	f := newUpdFixture(t)
	f.status = map[string]any{"phase": "done", "previous_kept": true, "previous_version": "r1.1.0", "installed_version": "r1.1.0", "rollback_available": false}
	code, out := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`)
	if code != http.StatusConflict || f.rollbacks != 0 || !strings.Contains(fmt.Sprint(out["detail"]), "r1.1.0 is kept for rollback and is the version running now") {
		t.Fatalf("same version: %d %v rollbacks=%d", code, out, f.rollbacks)
	}
	// A host status without rollback_available: judged by the versions it reports.
	f.status = map[string]any{"phase": "done", "previous_kept": true, "previous_version": "1.1.0", "installed_version": "r1.1.0"}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusConflict || f.rollbacks != 0 {
		t.Fatalf("same version, older host: %d", code)
	}
	f.status = map[string]any{"phase": "done", "previous_kept": true, "installed_version": "r1.1.0"}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusAccepted || f.rollbacks != 1 {
		t.Fatalf("unknown kept version: %d", code)
	}
	f.status = map[string]any{"phase": "failed", "previous_kept": true, "previous_version": "r1.1.0", "installed_version": "r1.1.0", "rollback_available": true}
	if code, _ := f.do(t, http.MethodPost, "/v1/update/rollback", `{"confirm":true}`); code != http.StatusAccepted || f.rollbacks != 2 {
		t.Fatalf("host says available (pending point): %d", code)
	}
}
