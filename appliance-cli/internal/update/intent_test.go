package update_test

import (
	"archive/tar"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const intentTestToken = "0123456789abcdef0123456789abcdef"

func smallUpdateTar(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, body := range map[string]string{"manifest.json": "{}", "manifest.json.sig": "sig"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body)), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// grok review P2 (W4-U r3 follow-ups): Apply checks free space, verifies the bundle and runs the
// shared pre-check before it takes the update lock. In that window amastan-agent saw nothing
// running (no lock file, no transient unit when started from the console), so the hourly sweep
// (slot older than 24 h) and a new Admin UI upload removed the slot Apply was reading. Apply now
// holds the intent lock from its first step; the agent removes update files only while it holds
// that lock exclusively. The agent here uses its default lock path (the same live root).
func TestPreLockApplyKeepsItsSlotFromTheAgent(t *testing.T) {
	root := testRoot(t)
	bundle := uploadedBundle(t, root)
	old := time.Now().Add(-25 * time.Hour)
	if err := os.Chtimes(bundle, old, old); err != nil {
		t.Fatal(err)
	}
	srv := agent.New(agent.Config{
		Token:              intentTestToken,
		UpdateRoot:         update.Root(),
		UpdateReserveBytes: 1024,
		UpdateFreeBytes:    func(string) (uint64, error) { return 1 << 40, nil },
		// What the agent saw before: the update lock file (Apply has not taken it yet).
		UpdateBusy: func() (bool, error) {
			_, err := os.Lstat(update.LockPath())
			return err == nil, nil
		},
	})
	h := srv.Handler()

	var swept int
	var sweepErr error
	slotAfterSweep, slotAfterUpload := false, false
	uploadCode := 0
	ran := false
	deps := baseDeps(t)
	backupAt := deps.Now().Add(-5 * time.Minute)
	deps.LatestBackupAt = func() (time.Time, bool, error) {
		if !ran { // inside SharedPreCheck: before Apply takes the update lock
			ran = true
			swept, sweepErr = srv.SweepUpdateSlots()
			_, err := os.Stat(filepath.Join(bundle, "manifest.json"))
			slotAfterSweep = err == nil
			body := smallUpdateTar(t)
			req := httptest.NewRequest(http.MethodPost, "/v1/update/upload", bytes.NewReader(body))
			req.Header.Set(agent.TokenHeader, intentTestToken)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			uploadCode = rec.Code
			_, err = os.Stat(filepath.Join(bundle, "manifest.json"))
			slotAfterUpload = err == nil
		}
		return backupAt, true, nil
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "console", Deps: deps})
	if !ran {
		t.Fatal("the pre-check hook did not run")
	}
	if !slotAfterSweep || swept != 0 || sweepErr != nil {
		t.Fatalf("the sweep removed the slot of a running update: kept=%v swept=%d err=%v", slotAfterSweep, swept, sweepErr)
	}
	if !slotAfterUpload || uploadCode != http.StatusConflict {
		t.Fatalf("a new upload removed the slot of a running update: kept=%v code=%d", slotAfterUpload, uploadCode)
	}
	if err != nil || task == nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	// After the run the agent can sweep again (nothing left: Apply removed its own slot).
	if n, err := srv.SweepUpdateSlots(); err != nil || n != 0 {
		t.Fatalf("sweep after the run: n=%d err=%v", n, err)
	}
}

// grok review P4: the incoming/<name> pattern never matches "." or ".." (or any name safefs
// refuses), so a refused name can never reach removal.
func TestIncomingNameNeverMatchesADotName(t *testing.T) {
	for _, bad := range []string{".", "..", ".bundle", "...", "a/b", ""} {
		if update.IncomingNameRe.MatchString(bad) {
			t.Fatalf("IncomingNameRe matches %q", bad)
		}
	}
	for _, good := range []string{"bundle", "amastan-update-lite-r1.1.1", "r1.1.1", "a..b", "_x"} {
		if !update.IncomingNameRe.MatchString(good) {
			t.Fatalf("IncomingNameRe refuses %q", good)
		}
	}
}
