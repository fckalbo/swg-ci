package breakglass

import (
	"errors"
	"fmt"
)

// Describe turns an install error into a sentence for the customer (console,
// Admin UI). The audit log keeps the short reason code.
func Describe(err error) string {
	if err == nil {
		return ""
	}
	var aw *ActiveWindowError
	if errors.As(err, &aw) {
		return fmt.Sprintf("A support window is already open until %s. Close it before installing another bundle.", aw.NotAfter)
	}
	var rr RefusalReason
	if errors.As(err, &rr) {
		switch rr {
		case RefuseBadSignature:
			return "The bundle is not signed by Amastan (or the .sig file does not belong to this .json file)."
		case RefuseNoVendorKey:
			return "This appliance has no Amastan support key, so it cannot accept bundles."
		case RefuseWrongAppliance:
			return "This bundle was issued for another appliance. Send support the Appliance ID shown here."
		case RefuseExpired:
			return "This bundle has expired. Ask support for a new one."
		case RefuseNotYetValid:
			return "This bundle is not valid yet. Check the appliance clock, or wait for its start time."
		case RefuseWindowTooLong:
			return "This bundle's window is longer than 72 hours, which is not allowed."
		case RefuseReplayedNonce:
			return "This bundle was already used once. Ask support for a new one."
		case RefuseBadSupportKey:
			return "The bundle's support key is not an ssh-ed25519 key."
		case RefuseBadBundleVersion, RefuseMissingField:
			return "The file is not a valid support bundle."
		case RefuseApplianceIDNotSet:
			return "This appliance has no ID yet. Finish Setup first."
		case RefuseNoMgmtIP:
			return "The management address is not set, so support SSH cannot be limited to it. Finish Setup first."
		}
	}
	if errors.Is(err, ErrApplianceIDNotSet) {
		return "This appliance has no ID yet. Finish Setup first."
	}
	if errors.Is(err, ErrBundleTooLarge) {
		return "The file is too large to be a support bundle."
	}
	return err.Error()
}

// IsRefusal reports whether err is a bundle refusal (customer error) rather
// than a host failure.
func IsRefusal(err error) bool {
	var aw *ActiveWindowError
	var rr RefusalReason
	return errors.As(err, &aw) || errors.As(err, &rr) || errors.Is(err, ErrApplianceIDNotSet) || errors.Is(err, ErrBundleTooLarge)
}
