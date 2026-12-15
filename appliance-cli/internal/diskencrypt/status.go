package diskencrypt

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Encryption state for PublicStatus / StatusHuman / ST-19 (W4-HW-d r6).
// A probe error is never "not encrypted" and never silent "off".
const (
	EncryptionStateEncrypted    = "encrypted"
	EncryptionStateNotEncrypted = "not_encrypted"
	EncryptionStateUnknown      = "unknown"
)

// PublicStatus is the safe JSON view for amastan disk status and selftest.
type PublicStatus struct {
	EncryptionOn bool `json:"encryption_on"`
	// EncryptionState is encrypted | not_encrypted | unknown (explicit; never omit probe errors as off).
	EncryptionState  string `json:"encryption_state"`
	EncryptionReason string `json:"encryption_reason,omitempty"`
	UnlockMethod     string `json:"unlock_method"`
	TPM              string `json:"tpm"`
	KeyslotCount     int    `json:"keyslot_count"`
	BootstrapRemoved bool   `json:"bootstrap_removed"`
	ReencryptActive  bool   `json:"reencrypt_active"`
	// Measured re-encrypt progress (W4-HW-d). Percent only when ProgressMeasured.
	ProgressMeasured bool              `json:"progress_measured,omitempty"`
	ProgressBytes    uint64            `json:"progress_bytes,omitempty"`
	ProgressTotal    uint64            `json:"progress_total,omitempty"`
	ProgressPercent  float64           `json:"progress_percent,omitempty"`
	NextStep         string            `json:"next_step,omitempty"`
	Steps            map[string]bool   `json:"steps"`
	Keyslots         map[string]string `json:"keyslots,omitempty"`
}

// FromState maps persisted state to a public view (keyslot count prefers live header when available).
func FromState(st State) PublicStatus {
	return FromStateRoot(st, "")
}

// FromStateRoot is FromState with progress read from root/run/amastan/reencrypt-progress.json.
// Encryption carries three states (r6): encrypted / not_encrypted / unknown (probe error + reason).
func FromStateRoot(st State, root string) PublicStatus {
	steps := make(map[string]bool, len(StepOrder))
	for _, s := range StepOrder {
		steps[s] = st.StepDone(s)
	}
	keyslotCount := len(st.Keyslots)
	device := st.Device
	encState := ""
	encReason := ""

	fromEnrolment := st.StepDone(StepUnlockBootstrap) || st.Device != ""
	if fromEnrolment {
		encState = EncryptionStateEncrypted
		if device == "" {
			// Resolve live device for keyslot probe when state omitted it.
			if d, err := RootSourceDevice(); err == nil {
				device = d
			}
			// Probe errors do not demote enrolment-backed encrypted state.
		}
	} else if device == "" {
		d, err := RootSourceDevice()
		switch {
		case err == nil:
			device = d
			encState = EncryptionStateEncrypted
		case errors.Is(err, ErrRootNotEncrypted):
			encState = EncryptionStateNotEncrypted
		default:
			encState = EncryptionStateUnknown
			if err != nil {
				encReason = err.Error()
			}
		}
	} else {
		encState = EncryptionStateEncrypted
	}

	if device != "" && encState == EncryptionStateEncrypted {
		if hdr, err := ProbeLUKS(device); err == nil && hdr.Luks2Slots > 0 {
			keyslotCount = hdr.Luks2Slots
			if hdr.ReencryptActive {
				st.Reencrypt.Started = true
				st.Reencrypt.Completed = false
			}
		}
	}
	out := PublicStatus{
		EncryptionOn:     encState == EncryptionStateEncrypted,
		EncryptionState:  encState,
		EncryptionReason: encReason,
		UnlockMethod:     st.UnlockMethod,
		TPM:              st.TPM,
		KeyslotCount:     keyslotCount,
		BootstrapRemoved: st.BootstrapRemoved,
		ReencryptActive:  st.Reencrypt.Started && !st.Reencrypt.Completed,
		NextStep:         st.NextStep(),
		Steps:            steps,
		Keyslots:         st.Keyslots,
	}
	if out.UnlockMethod == "" {
		switch st.TPM {
		case "present":
			out.UnlockMethod = "tpm"
		case "absent":
			out.UnlockMethod = "manual-passphrase"
		default:
			out.UnlockMethod = "pending"
		}
	}
	if out.ReencryptActive {
		if p, err := LoadReencryptProgress(root); err == nil {
			out.ApplyProgress(p)
		}
	}
	return out
}

// WriteStatusJSON prints JSON to stdout.
func WriteStatusJSON(root string, w *os.File) error {
	st, err := LoadState(root)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(FromStateRoot(st, root))
}

// StatusHuman is one line for operators.
func StatusHuman(root string) (string, error) {
	st, err := LoadState(root)
	if err != nil {
		return "", err
	}
	pub := FromStateRoot(st, root)
	switch pub.EncryptionState {
	case EncryptionStateUnknown:
		reason := pub.EncryptionReason
		if reason == "" {
			reason = "probe failed"
		}
		return fmt.Sprintf("disk encryption: unknown (%s)", reason), nil
	case EncryptionStateNotEncrypted:
		return "disk encryption: not encrypted", nil
	case EncryptionStateEncrypted:
		// continue below
	default:
		// Fail closed: missing state is unknown, never "off".
		if pub.EncryptionReason != "" {
			return fmt.Sprintf("disk encryption: unknown (%s)", pub.EncryptionReason), nil
		}
		return "disk encryption: unknown (encryption state unset)", nil
	}
	if pub.TPM == "absent" && !pub.ReencryptActive {
		return "disk encryption: on, unlock: manual passphrase (no TPM)", nil
	}
	if pub.ReencryptActive {
		if pub.ProgressMeasured {
			return ReencryptProgress{
				Measured: true, BytesDone: pub.ProgressBytes,
				BytesTotal: pub.ProgressTotal, Percent: pub.ProgressPercent,
			}.PlainLine(), nil
		}
		return ReencryptProgress{}.PlainLine(), nil
	}
	return fmt.Sprintf("disk encryption: on, unlock: %s", pub.UnlockMethod), nil
}

// ApplyProgress copies measured LUKS progress into a public status view.
func (pub *PublicStatus) ApplyProgress(p ReencryptProgress) {
	if pub == nil || !p.Measured {
		return
	}
	pub.ProgressMeasured = true
	pub.ProgressBytes = p.BytesDone
	pub.ProgressTotal = p.BytesTotal
	pub.ProgressPercent = p.Percent
}
