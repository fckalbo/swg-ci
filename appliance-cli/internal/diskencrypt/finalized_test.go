package diskencrypt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// noMarker pins "no disposable-VM marker", even on a host that has one.
func noMarker(t *testing.T) {
	t.Helper()
	SetDisposableMarkerPathForTest(filepath.Join(t.TempDir(), "no-marker"))
	t.Cleanup(ClearDisposableMarkerOverrideForTest)
}

// W2-M (F-068): Setup writes no secret until the disk enrolment is finalized. The check
// fails closed: no state, an unreadable state or a contradictory one is a refusal.
func TestRequireEnrolmentFinalized(t *testing.T) {
	noMarker(t)
	now := time.Now().UTC()
	full := func() State {
		st := defaultState()
		for _, s := range StepOrder {
			st.Steps[s] = StepRecord{CompletedAt: now}
		}
		st.SetupDone = true
		st.BootstrapRemoved = true
		st.Reencrypt = ReencryptState{
			Started: true, Completed: true,
			VolumeKeySHA256Before: strings.Repeat("a", 64),
			VolumeKeySHA256After:  strings.Repeat("b", 64),
		}
		return st
	}
	cases := []struct {
		name    string
		mutate  func(*State)
		raw     string // written instead of the state when set
		absent  bool
		wantErr string
	}{
		{name: "finalized", mutate: func(*State) {}},
		{name: "no state file", absent: true, wantErr: "not finalized"},
		{name: "unreadable state", raw: `{"steps":{"finalize":{}},"setup_done":true`, wantErr: "disk enrolment state"},
		{name: "finalize missing", mutate: func(st *State) { delete(st.Steps, StepFinalize) }, wantErr: "not finalized"},
		{name: "setup_done missing", mutate: func(st *State) { st.SetupDone = false }, wantErr: "not finalized"},
		{name: "reencrypt started not completed", mutate: func(st *State) { st.Reencrypt.Completed = false }, wantErr: "re-encryption"},
		{name: "completed without fingerprints", mutate: func(st *State) { st.Reencrypt.VolumeKeySHA256After = "" }, wantErr: "volume key"},
		{name: "volume key unchanged", mutate: func(st *State) { st.Reencrypt.VolumeKeySHA256After = st.Reencrypt.VolumeKeySHA256Before }, wantErr: "volume key"},
		{name: "bootstrap_removed false", mutate: func(st *State) { st.BootstrapRemoved = false }, wantErr: "bootstrap"},
		// No disposable-VM marker (noMarker): a host must show the re-encryption record.
		{name: "no re-encryption record", mutate: func(st *State) { st.Reencrypt = ReencryptState{} }, wantErr: "re-encryption"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			switch {
			case tc.absent:
			case tc.raw != "":
				if err := os.MkdirAll(root+"/var/lib/amastan", 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(StatePath(root), []byte(tc.raw), 0o600); err != nil {
					t.Fatal(err)
				}
			default:
				st := full()
				tc.mutate(&st)
				if err := SaveState(root, st); err != nil {
					t.Fatal(err)
				}
			}
			err := RequireEnrolmentFinalized(root)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("finalized enrolment refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// The setup package's fixtures record finalize without a re-encryption record; that is accepted
// only while the disposable-VM marker is valid, and a contradictory record is still refused.
func TestRequireEnrolmentFinalizedFixtureWithoutRecordOnlyUnderMarker(t *testing.T) {
	root := t.TempDir()
	st := defaultState()
	st.Steps[StepFinalize] = StepRecord{CompletedAt: time.Now().UTC()}
	st.SetupDone = true
	if err := SaveState(root, st); err != nil {
		t.Fatal(err)
	}
	noMarker(t)
	if err := RequireEnrolmentFinalized(root); err == nil {
		t.Fatal("no marker: a state without a re-encryption record must be refused")
	}
	marker := root + "/disposable-vm-test"
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDisposableMarkerPathForTest(marker)
	t.Cleanup(ClearDisposableMarkerOverrideForTest)
	if err := RequireEnrolmentFinalized(root); err != nil {
		t.Fatalf("marker: fixture state refused: %v", err)
	}
	st.Reencrypt.Started = true
	if err := SaveState(root, st); err != nil {
		t.Fatal(err)
	}
	if err := RequireEnrolmentFinalized(root); err == nil || !strings.Contains(err.Error(), "re-encryption") {
		t.Fatalf("marker: started-not-completed must still be refused, got %v", err)
	}
}
