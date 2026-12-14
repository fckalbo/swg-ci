package diskencrypt

import (
	"encoding/json"
	"fmt"
	"os"
)

// PublicStatus is the safe JSON view for amastan disk status and selftest.
type PublicStatus struct {
	EncryptionOn     bool              `json:"encryption_on"`
	UnlockMethod     string            `json:"unlock_method"`
	TPM              string            `json:"tpm"`
	KeyslotCount     int               `json:"keyslot_count"`
	BootstrapRemoved bool              `json:"bootstrap_removed"`
	ReencryptActive  bool              `json:"reencrypt_active"`
	NextStep         string            `json:"next_step,omitempty"`
	Steps            map[string]bool   `json:"steps"`
	Keyslots         map[string]string `json:"keyslots,omitempty"`
}

// FromState maps persisted state to a public view (keyslot count prefers live header when available).
func FromState(st State) PublicStatus {
	steps := make(map[string]bool, len(StepOrder))
	for _, s := range StepOrder {
		steps[s] = st.StepDone(s)
	}
	keyslotCount := len(st.Keyslots)
	device := st.Device
	if device == "" {
		if d, err := RootSourceDevice(); err == nil {
			device = d
		}
	}
	if device != "" {
		if hdr, err := ProbeLUKS(device); err == nil && hdr.Luks2Slots > 0 {
			keyslotCount = hdr.Luks2Slots
			if hdr.ReencryptActive {
				st.Reencrypt.Started = true
				st.Reencrypt.Completed = false
			}
		}
	}
	out := PublicStatus{
		EncryptionOn:     st.StepDone(StepUnlockBootstrap) || device != "",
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
	return enc.Encode(FromState(st))
}

// StatusHuman is one line for operators.
func StatusHuman(root string) (string, error) {
	st, err := LoadState(root)
	if err != nil {
		return "", err
	}
	pub := FromState(st)
	if !pub.EncryptionOn {
		return "disk encryption: off", nil
	}
	if pub.TPM == "absent" {
		return "disk encryption: on, unlock: manual passphrase (no TPM)", nil
	}
	if pub.ReencryptActive {
		return "disk encryption: on, re-encryption in progress", nil
	}
	return fmt.Sprintf("disk encryption: on, unlock: %s", pub.UnlockMethod), nil
}
