package diskencrypt

import "fmt"

// RunVerifyFinalized runs the read-only verify-finalized step against the live LUKS header.
func RunVerifyFinalized(r Runner) error {
	return r.RunScriptStep(StepVerifyFinalized)
}

// VerifyFinalizedOnHost reports whether the enrolment state and the live LUKS header both show
// finalize is safe. On a production host it is invoked via amastan-priv; fail closed on error.
func VerifyFinalizedOnHost() error {
	if TestOverridesActive() {
		return nil
	}
	r := Runner{
		ScriptPath: ResolveScriptPath(false, HostIsLabAppliance()),
	}
	if err := RunVerifyFinalized(r); err != nil {
		return fmt.Errorf("live disk verification failed: complete the setup wizard Storage (disk encryption) step and try again (%w)", err)
	}
	return nil
}
