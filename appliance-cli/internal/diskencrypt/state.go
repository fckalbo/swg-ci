package diskencrypt

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	StateRelPath = "var/lib/amastan/disk-encryption.json"
	StateVersion = 1
)

// Step names (also used by amastan-priv disk-enrol-step).
const (
	StepUnlockBootstrap = "unlock-bootstrap"
	StepReencrypt       = "reencrypt"
	StepAddRecovery     = "add-recovery"
	StepTPMBind         = "tpm-bind"
	StepRemoveBootstrap = "remove-bootstrap"
	StepFinalize        = "finalize"
)

var StepOrder = []string{
	StepUnlockBootstrap,
	StepReencrypt,
	StepAddRecovery,
	StepTPMBind,
	StepRemoveBootstrap,
	StepFinalize,
}

// State is persisted without secrets (paths resolved with root prefix in tests).
type State struct {
	Version             int                   `json:"version"`
	Device              string                `json:"device,omitempty"`
	Mapper              string                `json:"mapper,omitempty"`
	TPM                 string                `json:"tpm"` // present | absent
	PCRs                []string              `json:"pcrs,omitempty"`
	Keyslots            map[string]string     `json:"keyslots,omitempty"`
	Steps               map[string]StepRecord `json:"steps"`
	Reencrypt           ReencryptState        `json:"reencrypt"`
	BootstrapRemoved    bool                  `json:"bootstrap_removed"`
	KeyslotCount        int                   `json:"keyslot_count,omitempty"`
	UnlockMethod        string                `json:"unlock_method"` // tpm | manual-passphrase | pending
	SetupDone           bool                  `json:"setup_done"`
	RecoveryConfirmHint string                `json:"recovery_confirm_hint,omitempty"` // deprecated: not written in G1 (confirm UI uses in-memory code only)
	UpdatedAt           time.Time             `json:"updated_at"`
}

type StepRecord struct {
	CompletedAt time.Time `json:"completed_at"`
	Detail      string    `json:"detail,omitempty"`
}

type ReencryptState struct {
	Started               bool      `json:"started"`
	Completed             bool      `json:"completed"`
	Resumed               bool      `json:"resumed,omitempty"`
	VolumeKeySHA256Before string    `json:"volume_key_sha256_before,omitempty"`
	VolumeKeySHA256After  string    `json:"volume_key_sha256_after,omitempty"`
	UpdatedAt             time.Time `json:"updated_at,omitempty"`
}

func defaultState() State {
	return State{
		Version:   StateVersion,
		TPM:       "unknown",
		Steps:     map[string]StepRecord{},
		Keyslots:  map[string]string{},
		Reencrypt: ReencryptState{},
	}
}

// StatePath returns the state file path under an optional root (empty = live host).
func StatePath(root string) string {
	if root == "" {
		return "/" + StateRelPath
	}
	return filepath.Join(root, StateRelPath)
}

// LoadState reads disk-encryption.json; missing file yields a fresh state.
func LoadState(root string) (State, error) {
	path := StatePath(root)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return defaultState(), nil
		}
		return State{}, err
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, err
	}
	if st.Steps == nil {
		st.Steps = map[string]StepRecord{}
	}
	if st.Keyslots == nil {
		st.Keyslots = map[string]string{}
	}
	return st, nil
}

// SaveState writes mode 0600 (secrets are never stored here).
func SaveState(root string, st State) error {
	path := StatePath(root)
	st.UpdatedAt = time.Now().UTC()
	st.Version = StateVersion
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// StepDone reports whether a step completed.
func (st State) StepDone(name string) bool {
	_, ok := st.Steps[name]
	return ok
}

// NextStep returns the first incomplete step in order, or empty if all done.
func (st State) NextStep() string {
	for _, s := range StepOrder {
		if !st.StepDone(s) {
			return s
		}
	}
	return ""
}

// CompleteStep marks a step completed (idempotent).
func CompleteStep(root string, st *State, name, detail string) error {
	if st == nil {
		return errors.New("nil state")
	}
	for _, s := range StepOrder {
		if s == name {
			if _, ok := st.Steps[name]; !ok {
				st.Steps[name] = StepRecord{CompletedAt: time.Now().UTC(), Detail: detail}
			}
			return SaveState(root, *st)
		}
	}
	return fmt.Errorf("unknown step %q", name)
}
