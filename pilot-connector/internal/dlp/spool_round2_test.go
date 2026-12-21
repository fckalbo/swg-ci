package dlp

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// corruptLastRecord flips the last byte of the live spool file and returns the damaged record.
func corruptLastRecord(t *testing.T) []byte {
	t.Helper()
	live := liveSpoolFile(t)
	raw, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	n := lastFrameLen(t, raw)
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(live, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), raw[len(raw)-n:]...)
}

const quarantineCapForTest = 5 << 20

// Round 2: the quarantine file is capped (5 MiB). When full, the oldest records go first.
func TestQuarantineIsCappedDroppingTheOldest(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	// 96 records of 64 KiB (6 MiB): more than the cap, as a long-unread quarantine could hold.
	var old [][]byte
	var buf bytes.Buffer
	for i := 0; i < 96; i++ {
		rec := bytes.Repeat([]byte{byte(i + 1)}, 64<<10)
		old = append(old, rec)
		_ = writeFrame(&buf, rec)
	}
	if err := os.MkdirAll(stateDirForTest(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(quarantinePath(), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := AppendSpoolV2("tok", Event{FileName: "x.docx"}); err != nil {
		t.Fatal(err)
	}
	bad := corruptLastRecord(t)
	if _, err := LoadSpoolV2("tok"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(quarantinePath())
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > quarantineCapForTest {
		t.Fatalf("quarantine is %d bytes, cap is %d", len(raw), quarantineCapForTest)
	}
	if !bytes.Contains(raw, bad) {
		t.Fatal("the newest quarantined record must be kept")
	}
	if bytes.Contains(raw, old[0]) {
		t.Fatal("the oldest quarantined record must be dropped first")
	}
	if !bytes.Contains(raw, old[len(old)-1]) {
		t.Fatal("recent quarantined records must be kept")
	}
}

// Round 2: a quarantine that cannot be written (full disk, broken file) never stops the flush.
func TestFlushProceedsWhenQuarantineCannotBeWritten(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	if err := AppendSpoolV2("tok", Event{FileName: "ok.docx"}); err != nil {
		t.Fatal(err)
	}
	if err := AppendSpoolV2("tok", Event{FileName: "bad.docx"}); err != nil {
		t.Fatal(err)
	}
	corruptLastRecord(t)
	// A directory where the quarantine file should be: every write to it fails.
	if err := os.Mkdir(quarantinePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	srv := &eventsServer{}
	ts := httptest.NewServer(http.HandlerFunc(srv.handler))
	defer ts.Close()
	n, err := FlushSpool(ts.URL, "tok")
	if err != nil {
		t.Fatalf("flush must not stop on a quarantine write failure: %v", err)
	}
	if n != 1 || strings.Join(srv.sent(), ",") != "ok.docx" {
		t.Fatalf("accepted %d, sent %v; want ok.docx", n, srv.sent())
	}
	left, err := LoadSpoolV2("tok")
	if err != nil || len(left) != 0 {
		t.Fatalf("spool after flush: %v, %v", names(left), err)
	}
}

// Round 2: the CLI (dlp-flush) and the service must not flush at the same time, or the same
// events are sent twice. The second process runs this test binary (helper below).
func TestSecondProcessDoesNotFlushWhileOneIsInFlight(t *testing.T) {
	if os.Getenv("SWG_DLP_FLUSH_HELPER") == "1" {
		t.Skip("helper mode")
	}
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	fakeDPAPI(t)
	if err := AppendSpoolV2("tok", Event{FileName: "once.docx"}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var got []string
	first := true
	inFlight := make(chan struct{})
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, string(raw))
		block := first
		first = false
		mu.Unlock()
		if block {
			close(inFlight)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer ts.Close()

	done := make(chan error, 1)
	go func() {
		_, err := FlushSpool(ts.URL, "tok")
		done <- err
	}()
	<-inFlight

	cmd := exec.Command(os.Args[0], "-test.run=^TestFlushHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), "SWG_DLP_FLUSH_HELPER=1", "PILOT_STATE_DIR="+dir, "SWG_DLP_FLUSH_URL="+ts.URL)
	out, _ := cmd.CombinedOutput()
	close(release)
	firstErr := <-done
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("the appliance received %d posts, want 1 (first flush: %v; second process output:\n%s)", len(got), firstErr, out)
	}
	if firstErr != nil {
		t.Fatalf("first flush: %v", firstErr)
	}
	if !strings.Contains(string(out), "HELPER accepted=0") {
		t.Fatalf("second process must not send anything:\n%s", out)
	}
}

// TestFlushHelperProcess is the second process of the test above.
func TestFlushHelperProcess(t *testing.T) {
	if os.Getenv("SWG_DLP_FLUSH_HELPER") != "1" {
		t.Skip("helper for TestSecondProcessDoesNotFlushWhileOneIsInFlight")
	}
	fakeDPAPI(t)
	n, err := FlushSpool(os.Getenv("SWG_DLP_FLUSH_URL"), "tok")
	fmt.Printf("HELPER accepted=%d err=%v\n", n, err)
}

func stateDirForTest() string { return os.Getenv("PILOT_STATE_DIR") }
