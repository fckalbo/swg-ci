package update

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Phase values recorded in state.json for power-loss recovery.
const (
	PhaseIdle             = "idle"
	PhaseVerifying        = "verifying"
	PhaseVerified         = "verified" // verify-only (console stage verb); not an apply phase
	PhaseStaging          = "staging"
	PhaseSnapshotting     = "snapshotting"
	PhaseLoadingImages    = "loading_images"
	PhaseInstallingConfig = "installing_config"
	PhaseMigrating        = "migrating"
	PhaseWritingRelease   = "writing_release_env"
	PhaseRestarting       = "restarting"
	PhaseHealthWait       = "health_wait"
	PhaseHealthOK         = "health_ok" // health green; treat as success if crash before PhaseDone
	PhaseDone             = "done"
	PhaseFailed           = "failed"
	PhaseRollingBack      = "rolling_back"
)

// ApplyPhases are in-flight apply phases that must start rollback on boot.
// PhaseHealthOK is intentionally absent: health already passed.
var ApplyPhases = map[string]bool{
	PhaseSnapshotting:     true,
	PhaseLoadingImages:    true,
	PhaseInstallingConfig: true,
	PhaseMigrating:        true,
	PhaseWritingRelease:   true,
	PhaseRestarting:       true,
	PhaseHealthWait:       true,
}

// State is persisted under /var/lib/amastan/update/state.json.
type State struct {
	Phase              string `json:"phase"`
	TaskID             string `json:"task_id,omitempty"`
	BundleID           string `json:"bundle_id,omitempty"`
	ReleaseVersion     string `json:"release_version,omitempty"`
	ManifestSHA256     string `json:"manifest_sha256,omitempty"`
	LastAppliedVersion string `json:"last_applied_version,omitempty"`
	LastAppliedSHA256  string `json:"last_applied_sha256,omitempty"`
	PreviousVersion    string `json:"previous_version,omitempty"`
	UpdatedAt          string `json:"updated_at"`
	Error              string `json:"error,omitempty"`
}

// keepLastGood copies the last good update's identity (version, manifest SHA-256, the version it
// replaced) from prior: an apply or a verify-only stage keeps them until a new update is confirmed
// healthy (Apply's health_ok overwrites them).
func (st *State) keepLastGood(prior *State) {
	if prior == nil {
		return
	}
	st.LastAppliedVersion = prior.LastAppliedVersion
	st.LastAppliedSHA256 = prior.LastAppliedSHA256
	st.PreviousVersion = prior.PreviousVersion
}

// LoadState reads state.json; missing file → idle.
func LoadState() (*State, error) {
	path := StatePath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &State{Phase: PhaseIdle}, nil
		}
		return nil, err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("update: bad state.json: %w", err)
	}
	if st.Phase == "" {
		st.Phase = PhaseIdle
	}
	return &st, nil
}

// SaveState writes state.json atomically (temp + rename).
func SaveState(st *State) error {
	if err := EnsureLayout(); err != nil {
		return err
	}
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicWrite(StatePath(), raw, 0o640)
}

// RecordVerified records a verify-only result (the console update-stage verb) as phase verified,
// unless an update or rollback is unfinished (UnfinishedRun): that state is kept as it is, so boot
// recovery and the rollback point it names are not lost. It reports whether it wrote the state.
func RecordVerified(vr *VerifyResult) (bool, error) {
	prior, err := LoadState()
	if err != nil {
		return false, err
	}
	if busy, err := UnfinishedRun(prior); err != nil || busy {
		return false, err
	}
	st := &State{
		Phase:          PhaseVerified,
		BundleID:       vr.ManifestSHA256,
		ReleaseVersion: vr.Manifest.ReleaseVersion,
		ManifestSHA256: vr.ManifestSHA256,
	}
	st.keepLastGood(prior)
	return true, SaveState(st)
}

func atomicWrite(path string, raw []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// NeedsBootRollback is true when state was left mid-apply.
func NeedsBootRollback(st *State) bool {
	if st == nil {
		return false
	}
	return ApplyPhases[st.Phase]
}
