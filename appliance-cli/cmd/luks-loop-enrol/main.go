// luks-loop-enrol: loop-test helper — same Go path as the wizard (PrepareRecoveryPending + RunEnrolStep).
package main

import (
	"fmt"
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "begin-recovery" {
		fmt.Fprintln(os.Stderr, "usage: luks-loop-enrol begin-recovery")
		os.Exit(2)
	}
	_ = os.Setenv("AMASTAN_PRIV_INVOKED", "1")
	// Same script resolution as the Setup wizard (internal/setup/disk_encrypt.go): the test-gated
	// AMASTAN_DISK_ENROL_SCRIPT only on a valid disposable host, else the packaged path.
	// DefaultScriptPath() looked under the cwd (appliance-cli/ under `go run`) and fell back to
	// /opt/amastan, which a CI runner does not have.
	disposable := diskencrypt.TestEnvValue("AMASTAN_I_AM_A_DISPOSABLE_VM") == "1" // W9-SEC1 R4: marker only
	r := diskencrypt.Runner{
		ScriptPath:   diskencrypt.ResolveScriptPath(disposable, diskencrypt.HostIsLabAppliance()),
		Device:       diskencrypt.TestEnvValue("AMASTAN_DISK_DEVICE"),
		DisposableVM: disposable,
	}
	code, err := diskencrypt.PrepareRecoveryPending("")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := diskencrypt.RunEnrolStep(r, diskencrypt.StepAddRecovery); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(code)
}
