package diskencrypt

import "fmt"

// RequireEnrolmentFinalized is Setup's gate before its first secret write (W2-M, F-068).
//
// Every copy of an appliance image starts with the same factory disk key. Until the enrolment
// records finalize, the disk may still be readable with it: the volume key may be the factory
// one (before reencrypt) or the factory key slot may still unlock the new one (before
// remove-bootstrap). first-boot-enrol.sh records finalize only after proving every earlier step,
// the volume key rotation, the bootstrap slot removal, a live header with no re-encryption in
// progress and no factory key file left; RunEnrolStep then sets setup_done.
//
// It fails closed: a missing, unreadable or contradictory state is a refusal, and so is a state
// without a completed re-encryption record whose volume key fingerprint changed.
func RequireEnrolmentFinalized(root string) error {
	st, err := LoadState(root)
	if err != nil {
		return fmt.Errorf("cannot read disk enrolment state %s: %w", StatePath(root), err)
	}
	if !st.StepDone(StepFinalize) || !st.SetupDone {
		next := st.NextStep()
		if next == "" {
			next = StepFinalize
		}
		return fmt.Errorf("disk enrolment not finalized (next step %s): complete Storage (disk encryption) first; nothing was written", next)
	}
	r := st.Reencrypt
	if r == (ReencryptState{}) && TestOverridesActive() {
		// Disposable-VM and unit-test fixtures record finalize without a re-encryption record
		// (setup's applyFixtureEnv, fullapplyFixture). Never on a host without the marker.
		return nil
	}
	if !r.Completed {
		return fmt.Errorf("re-encryption has not completed; nothing was written")
	}
	if r.VolumeKeySHA256Before == "" || r.VolumeKeySHA256After == "" {
		return fmt.Errorf("re-encryption record has no volume key fingerprints; nothing was written")
	}
	if r.VolumeKeySHA256Before == r.VolumeKeySHA256After {
		return fmt.Errorf("volume key not rotated by re-encryption; nothing was written")
	}
	if !st.StepDone(StepRemoveBootstrap) {
		return fmt.Errorf("disk enrolment not finalized (next step %s): complete Storage (disk encryption) first; nothing was written", StepRemoveBootstrap)
	}
	if !st.BootstrapRemoved {
		return fmt.Errorf("bootstrap key slot not removed in the enrolment record; nothing was written")
	}
	return nil
}

// StepVerifyFinalized is a read-only first-boot-enrol.sh step: live LUKS checks, no state write.
const StepVerifyFinalized = "verify-finalized"
