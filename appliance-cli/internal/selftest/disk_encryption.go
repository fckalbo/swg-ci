package selftest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

const labApplianceMarker = "/etc/amastan/lab-appliance"

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func diskEncryptionRequired(root string) bool {
	if fileExists("/etc/amastan/disk-encryption-required") {
		return true
	}
	if root != "" && fileExists(filepath.Join(root, "etc/amastan/disk-encryption-required")) {
		return true
	}
	return diskencrypt.TestEnvValue("AMASTAN_DISK_ENCRYPTION_REQUIRED") == "1" // W9-SEC1 R4: marker only
}

// DiskEncryption is ST-19: LUKS enrolment health (host).
func (r *Runner) DiskEncryption() Check {
	c := Check{ID: "ST-19", Title: "Disk encryption enrolment"}
	root := diskencrypt.SelftestRootOverride()
	if root == "" && r.DiskEncryptRoot != "" {
		root = r.DiskEncryptRoot
	}
	statePath := diskencrypt.StatePath(root)
	_, stateErr := os.Stat(statePath)
	stateMissing := os.IsNotExist(stateErr)
	st, err := diskencrypt.LoadState(root)
	if err != nil && !stateMissing {
		c.Status, c.Detail, c.AmsCode = Fail, "state unreadable: "+err.Error(), "AMS-8001"
		c.Fix = "amastan disk status --json"
		return c
	}
	device := st.Device
	var rootDevErr error
	if device == "" && root == "" {
		d, derr := diskencrypt.RootSourceDevice()
		switch {
		case errors.Is(derr, diskencrypt.ErrRootNotEncrypted):
			// (a) successful probe: root is not on LUKS — keep prior Skip/required behaviour.
			rootDevErr = nil
		case derr != nil:
			// (b) probe error / ambiguous / unknown — fail closed (r5/r6).
			rootDevErr = derr
		default:
			device = d
		}
	}
	var hdr diskencrypt.LUKSMetadata
	if device != "" {
		if h, perr := diskencrypt.ProbeLUKS(device); perr == nil {
			hdr = h
		}
	}
	pub := diskencrypt.FromState(st)
	// When probing the live host, align ST-19 with PublicStatus three states (r6).
	if root == "" && pub.EncryptionState == diskencrypt.EncryptionStateUnknown && rootDevErr == nil && pub.EncryptionReason != "" {
		rootDevErr = errors.New(pub.EncryptionReason)
	}
	if stateMissing && device != "" && hdr.Luks2Slots > 0 {
		c.Status, c.Detail, c.AmsCode = Fail, "LUKS header present but enrolment state missing", "AMS-8001"
		c.Fix = "complete setup storage step or restore disk-encryption.json"
		return c
	}
	if stateMissing {
		if rootDevErr != nil {
			c.Status, c.Detail, c.AmsCode = Fail, "cannot resolve root device: "+rootDevErr.Error(), "AMS-8001"
			c.Fix = "amastan disk status --json"
			return c
		}
		if device != "" {
			if _, err := diskencrypt.ProbeLUKS(device); err != nil {
				msg := "root is not LUKS-encrypted and enrolment state is missing"
				if diskEncryptionRequired(root) {
					c.Status, c.Detail, c.AmsCode = Fail, msg, "AMS-8001"
					c.Fix = "complete setup storage step (disk encryption required)"
					return c
				}
				c.Status, c.Detail = Skip, "disk encryption: not configured on this host"
				return c
			}
		}
		if diskEncryptionRequired(root) {
			c.Status, c.Detail, c.AmsCode = Fail, "disk encryption required but root is not LUKS (or enrolment state missing)", "AMS-8001"
			c.Fix = "complete setup storage step (disk encryption required)"
			return c
		}
		c.Status, c.Detail = Skip, "disk encryption: not encrypted (no LUKS root and no state)"
		return c
	}
	if hdr.ReencryptActive || pub.ReencryptActive {
		c.Status, c.Detail, c.AmsCode = Fail, "LUKS re-encryption still in progress", "AMS-8003"
		c.Fix = "reboot to resume reencryption (amastan-luks-reencrypt-resume.service)"
		return c
	}
	if pub.EncryptionState == diskencrypt.EncryptionStateUnknown {
		reason := pub.EncryptionReason
		if reason == "" {
			reason = "probe failed"
		}
		c.Status, c.Detail, c.AmsCode = Fail, "cannot resolve root device: "+reason, "AMS-8001"
		c.Fix = "amastan disk status --json"
		return c
	}
	if !pub.EncryptionOn && !st.StepDone(diskencrypt.StepUnlockBootstrap) {
		c.Status, c.Detail, c.AmsCode = Fail, "disk encryption not active", "AMS-8001"
		c.Fix = "complete setup storage step or run first-boot enrolment"
		return c
	}
	if st.TPM == "absent" {
		c.Detail = "disk encryption: on, unlock: manual passphrase (no TPM)"
	} else if st.TPM == "present" {
		c.Detail = fmt.Sprintf("disk encryption: on, unlock: tpm (%d keyslots)", pub.KeyslotCount)
	} else {
		c.Detail = fmt.Sprintf("disk encryption: on (%d keyslots)", pub.KeyslotCount)
	}
	if st.SetupDone {
		// Enrolment records the retired slot as keyslots.bootstrap = "removed".
		if v, hasBootstrap := st.Keyslots["bootstrap"]; (hasBootstrap && v != "removed") || !pub.BootstrapRemoved {
			c.Status, c.Detail, c.AmsCode = Fail, "bootstrap keyslot still mapped after setup", "AMS-8002"
			c.Fix = "amastan-priv disk-enrol-step remove-bootstrap"
			return c
		}
		if strings.TrimSpace(st.UnlockMethod) == "manual-passphrase" && st.TPM == "absent" {
			c.Status = Pass
			return c
		}
	}
	if !pub.BootstrapRemoved && hdr.Luks2Slots > 0 {
		c.Status, c.AmsCode = Warn, "AMS-8002"
		c.Detail += "; bootstrap keyslot not removed yet"
		c.Fix = "finish first-boot enrolment (remove-bootstrap step)"
		return c
	}
	if st.TPM == "present" && st.UnlockMethod == "manual-passphrase" {
		c.Status, c.Detail, c.AmsCode = Warn, "TPM present but unlock is manual", "AMS-8004"
		c.Fix = "amastan-priv disk-enrol-step tpm-bind"
		return c
	}
	c.Status = Pass
	if c.Detail == "" {
		c.Detail = "bootstrap removed: yes"
	} else {
		c.Detail += "; bootstrap removed: yes"
	}
	return c
}
