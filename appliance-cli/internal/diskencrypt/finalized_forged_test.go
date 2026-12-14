package diskencrypt

// W2-M fix round 1 (review P3): table-driven forged enrolment states that look finalized
// in one field but contradict the chain another step recorded.

import (
	"strings"
	"testing"
	"time"
)

func TestRequireEnrolmentFinalizedForgedStates(t *testing.T) {
	noMarker(t)
	now := time.Now().UTC()
	base := func() State {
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
		wantErr string
	}{
		{
			name: "bootstrap_removed false with every step recorded",
			mutate: func(st *State) {
				st.BootstrapRemoved = false
			},
			wantErr: "bootstrap",
		},
		{
			name: "bootstrap_removed true but remove-bootstrap step missing",
			mutate: func(st *State) {
				delete(st.Steps, StepRemoveBootstrap)
			},
			wantErr: "not finalized",
		},
		{
			name: "finalize and setup_done but reencrypt never started",
			mutate: func(st *State) {
				st.Reencrypt = ReencryptState{Completed: false}
			},
			wantErr: "re-encryption",
		},
		{
			name: "forged fingerprints identical after reencrypt",
			mutate: func(st *State) {
				st.Reencrypt.VolumeKeySHA256After = st.Reencrypt.VolumeKeySHA256Before
			},
			wantErr: "volume key",
		},
		{
			name: "forged finalize without setup_done",
			mutate: func(st *State) {
				st.SetupDone = false
			},
			wantErr: "not finalized",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := base()
			tc.mutate(&st)
			root := t.TempDir()
			if err := SaveState(root, st); err != nil {
				t.Fatal(err)
			}
			err := RequireEnrolmentFinalized(root)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
