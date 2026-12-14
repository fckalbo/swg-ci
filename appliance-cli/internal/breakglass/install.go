package breakglass

import (
	"errors"
	"fmt"
	"os"
	"time"
)

// InstallBundle validates and activates a breakglass bundle from JSON + detached .sig.
func InstallBundle(jsonPath string, now time.Time) error {
	_ = ExpireCheck(now)
	if err := ensureCanInstall(now); err != nil {
		var rr RefusalReason
		if errors.As(err, &rr) {
			AuditRefused(rr)
		} else if _, ok := err.(*ActiveWindowError); ok {
			AuditRefused(RefuseActiveBundle)
		}
		return err
	}

	vendorPath := ResolveVendorPubPath()
	if _, err := os.Stat(vendorPath); err != nil {
		AuditRefused(RefuseNoVendorKey)
		return RefuseNoVendorKey
	}
	vendorPub, err := LoadVendorPublicKey(vendorPath)
	if err != nil {
		AuditRefused(RefuseNoVendorKey)
		return RefuseNoVendorKey
	}

	b, err := LoadBundleFile(jsonPath)
	if err != nil {
		AuditRefused(RefuseMissingField)
		return err
	}
	sigPath := SigPathForBundle(jsonPath)
	sig, err := LoadDetachedSignature(sigPath)
	if err != nil {
		AuditRefused(RefuseBadSignature)
		return RefuseBadSignature
	}
	if err := VerifyBundleSignature(b, sig, vendorPub); err != nil {
		AuditRefused(RefuseBadSignature)
		return RefuseBadSignature
	}
	if err := ValidateBundleFields(b); err != nil {
		var rr RefusalReason
		if errors.As(err, &rr) {
			AuditRefused(rr)
		} else {
			AuditRefused(RefuseMissingField)
		}
		return err
	}
	localID, err := ReadLocalApplianceID()
	if err != nil {
		if errors.Is(err, ErrApplianceIDNotSet) {
			AuditRefused(RefuseApplianceIDNotSet)
			return ErrApplianceIDNotSet
		}
		return err
	}
	if localID != b.ApplianceID {
		AuditRefused(RefuseWrongAppliance)
		return RefuseWrongAppliance
	}
	if used, err := NonceUsed(b.Nonce); err != nil {
		return err
	} else if used {
		AuditRefused(RefuseReplayedNonce)
		return RefuseReplayedNonce
	}
	if err := ValidateWindowForNow(b, now); err != nil {
		var rr RefusalReason
		if errors.As(err, &rr) {
			AuditRefused(rr)
		}
		return err
	}

	mgmtIP := ManagementIP()
	if mgmtIP == "" {
		AuditRefused(RefuseNoMgmtIP)
		return RefuseNoMgmtIP
	}

	line, err := AuthorizedKeysLine(b)
	if err != nil {
		AuditRefused(RefuseBadSupportKey)
		return RefuseBadSupportKey
	}
	if err := OpenSSH(line, mgmtIP); err != nil {
		return fmt.Errorf("open ssh: %w", err)
	}
	if err := ScheduleExpireTimer(b.NotAfter); err != nil {
		_ = CloseSSH()
		return fmt.Errorf("schedule expire: %w", err)
	}
	st := &ActiveState{
		Bundle:      *b,
		InstalledAt: now.UTC().Format(time.RFC3339),
	}
	if err := SaveActiveState(st); err != nil {
		_ = CloseSSH()
		return err
	}
	if err := RecordNonce(b.Nonce); err != nil {
		_ = CloseSSH()
		return err
	}
	_ = AuditAppend("install-ok")
	_ = AuditAppend("opened")
	return nil
}
