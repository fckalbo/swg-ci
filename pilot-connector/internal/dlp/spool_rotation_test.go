package dlp

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// eventsServer is a stand-in /pilot/dlp/events that records the file names it was sent.
// onPost, when set, runs while the request is being answered (the flush is in flight).
type eventsServer struct {
	mu     sync.Mutex
	names  []string
	onPost func()
}

func (s *eventsServer) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var b Batch
	_ = json.Unmarshal(raw, &b)
	s.mu.Lock()
	for _, ev := range b.Events {
		s.names = append(s.names, ev.FileName)
	}
	hook := s.onPost
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"accepted":` + itoa(len(b.Events)) + `}`))
}

func (s *eventsServer) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]string(nil), s.names...)
	sort.Strings(out)
	return out
}

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

func names(evs []Event) []string {
	out := make([]string, 0, len(evs))
	for _, ev := range evs {
		out = append(out, ev.FileName)
	}
	sort.Strings(out)
	return out
}

// writeLegacyV2 writes records the way the token-keyed v2 spool (a9e65f52) wrote them.
func writeLegacyV2(t *testing.T, token string, evs ...Event) {
	t.Helper()
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(spoolV2Path(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, ev := range evs {
		line, _ := json.Marshal(ev)
		rec, err := sealRecord(line, spoolKey(token))
		if err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(f, rec); err != nil {
			t.Fatal(err)
		}
	}
}

// stateDirHolds reports whether any file left in the state directory still holds blob.
func stateDirHolds(t *testing.T, blob []byte) bool {
	t.Helper()
	entries, err := os.ReadDir(state.Dir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(state.Dir(), e.Name()))
		if err == nil && bytes.Contains(raw, blob) {
			return true
		}
	}
	return false
}

// AG-01: events spooled while the PC was offline must survive the device-token renewal (~23 days)
// and a re-enrol. Before the fix the key came from the token, the new token could not open the
// old records, LoadSpoolV2 skipped them and the flush deleted the file.
func TestSpoolKeepsEveryEventAcrossTokenChange(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	for _, n := range []string{"a.docx", "b.xlsx"} {
		if err := AppendSpoolV2("tok-old", Event{Path: `C:\u\` + n, FileName: n}); err != nil {
			t.Fatal(err)
		}
	}
	if err := AppendSpoolV2("tok-new", Event{Path: `C:\u\c.pdf`, FileName: "c.pdf"}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSpoolV2("tok-new")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.docx", "b.xlsx", "c.pdf"}; strings.Join(names(got), ",") != strings.Join(want, ",") {
		t.Fatalf("after the token change the spool holds %v, want %v", names(got), want)
	}

	srv := &eventsServer{}
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()
	n, err := FlushSpool(ts.URL, "tok-new")
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || strings.Join(srv.sent(), ",") != "a.docx,b.xlsx,c.pdf" {
		t.Fatalf("flush accepted %d, sent %v; want all three events", n, srv.sent())
	}
	left, _ := LoadSpoolV2("tok-new")
	if len(left) != 0 {
		t.Fatalf("sent events must leave the spool, still %v", names(left))
	}
}

// AG-01 migration: a v2 spool written by the previous agent under the token-derived key is read
// on the first run while the old token is still known, then survives the next token change.
func TestLegacyTokenKeyedSpoolMigratesThenSurvivesTokenChange(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	writeLegacyV2(t, "tok-old", Event{Path: `C:\u\old1.docx`, FileName: "old1.docx"}, Event{Path: `C:\u\old2.docx`, FileName: "old2.docx"})

	first, err := LoadSpoolV2("tok-old") // first run of the new agent: old token still current
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 {
		t.Fatalf("first run read %v, want both legacy events", names(first))
	}
	// Token renewal, then a new event under the new token.
	if err := AppendSpoolV2("tok-new", Event{Path: `C:\u\new.pdf`, FileName: "new.pdf"}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSpoolV2("tok-new")
	if err != nil {
		t.Fatal(err)
	}
	if want := "new.pdf,old1.docx,old2.docx"; strings.Join(names(got), ",") != want {
		t.Fatalf("after renewal the spool holds %v, want %s", names(got), want)
	}
}

// AG-02: an event recorded while the flush is in flight (sensor callback during the POST, or
// during the justify prompts) must not be deleted with the batch that was sent.
func TestFlushKeepsEventAppendedDuringFlush(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	if err := AppendSpoolV2("tok", Event{Path: `C:\u\sent.docx`, FileName: "sent.docx"}); err != nil {
		t.Fatal(err)
	}
	srv := &eventsServer{}
	var once sync.Once
	srv.onPost = func() {
		once.Do(func() {
			if err := AppendSpoolV2("tok", Event{Path: `C:\u\late.docx`, FileName: "late.docx"}); err != nil {
				t.Error(err)
			}
		})
	}
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()
	if _, err := FlushSpool(ts.URL, "tok"); err != nil {
		t.Fatal(err)
	}
	left, err := LoadSpoolV2("tok")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names(left), ",") != "late.docx" {
		t.Fatalf("after the flush the spool holds %v, want only the event appended during it", names(left))
	}
	if _, err := FlushSpool(ts.URL, "tok"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(srv.sent(), ",") != "late.docx,sent.docx" {
		t.Fatalf("server received %v, want each event once", srv.sent())
	}
}

// AG-01: a record the agent cannot open (key of a token that is gone, or damaged bytes) is kept
// in quarantine, never deleted by the flush.
func TestUnreadableRecordsAreQuarantinedNotDeleted(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	// A legacy record under a token that is no longer known.
	writeLegacyV2(t, "tok-gone", Event{Path: `C:\u\lost.docx`, FileName: "lost.docx"})
	legacy, err := os.ReadFile(spoolV2Path())
	if err != nil {
		t.Fatal(err)
	}
	legacyRec := legacy[4:]

	if err := AppendSpoolV2("tok", Event{Path: `C:\u\ok.docx`, FileName: "ok.docx"}); err != nil {
		t.Fatal(err)
	}
	if err := AppendSpoolV2("tok", Event{Path: `C:\u\bad.docx`, FileName: "bad.docx"}); err != nil {
		t.Fatal(err)
	}
	// Damage the last record of the live spool file (flip its last tag byte).
	live := liveSpoolFile(t)
	raw, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	lastLen := lastFrameLen(t, raw)
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(live, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	corruptRec := append([]byte(nil), raw[len(raw)-lastLen:]...)

	srv := &eventsServer{}
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()
	if _, err := FlushSpool(ts.URL, "tok"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(srv.sent(), ",") != "ok.docx" {
		t.Fatalf("sent %v, want only the readable event", srv.sent())
	}
	if !stateDirHolds(t, legacyRec) {
		t.Fatal("the record under the old token was deleted; it must be quarantined")
	}
	if !stateDirHolds(t, corruptRec) {
		t.Fatal("the damaged record was deleted; it must be quarantined")
	}
}

// liveSpoolFile is the spool file AppendSpoolV2 writes to (the only dlp-spool* data file).
func liveSpoolFile(t *testing.T) string {
	t.Helper()
	entries, err := os.ReadDir(state.Dir())
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, "dlp-spool") && strings.HasSuffix(n, ".enc") && !strings.Contains(n, "key") {
			if raw, err := os.ReadFile(filepath.Join(state.Dir(), n)); err == nil && len(raw) > 0 {
				found = append(found, n)
			}
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one live spool file, found %v", found)
	}
	return filepath.Join(state.Dir(), found[0])
}

func lastFrameLen(t *testing.T, raw []byte) int {
	t.Helper()
	last := -1
	for off := 0; off+4 <= len(raw); {
		n := int(binary.BigEndian.Uint32(raw[off : off+4]))
		if off+4+n > len(raw) {
			t.Fatal("truncated frame")
		}
		last = n
		off += 4 + n
	}
	if last < 0 {
		t.Fatal("no frame")
	}
	return last
}
