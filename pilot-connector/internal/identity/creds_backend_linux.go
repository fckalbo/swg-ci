//go:build linux

package identity

import "context"

// UseCredsBackendForTest makes systemd-creds present for this process, with run standing in for
// /usr/bin/systemd-creds and tpm2 saying whether the PC has a usable TPM 2.0. It lets the tests of
// other packages (the enrol command, the service) go through the real systemd-creds protector
// (seal, read-back, AMC1 blob, open) without the real tool. Nothing but tests calls it. restore
// puts the real backend back. The in-memory cache is emptied both times.
func UseCredsBackendForTest(run func(ctx context.Context, args []string, stdin []byte) ([]byte, error), tpm2 bool) (restore func()) {
	oldAvail, oldRun, oldTPM := credsAvailable, credsRun, tpm2Present
	cacheReset()
	credsAvailable = func() bool { return true }
	credsRun = run
	tpm2Present = func() bool { return tpm2 }
	return func() {
		credsAvailable, credsRun, tpm2Present = oldAvail, oldRun, oldTPM
		cacheReset()
	}
}

// ForgetCredsCacheForTest empties the in-memory cache of sealed values, as a new process (the
// service after the enrol command) starts with none, so the next open runs systemd-creds decrypt.
func ForgetCredsCacheForTest() { cacheReset() }
