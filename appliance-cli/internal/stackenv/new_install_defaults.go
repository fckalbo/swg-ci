package stackenv

// NewInstallDefaultKeys are non-secret stack .env keys that only a new install gets. The write
// that creates the stack .env adds them (MergeDotenv: Setup's apply, through the privileged
// verb stack-dotenv-install); no writer ever adds one to a stack .env that already exists, and
// none is taken from a caller. An appliance without the key keeps not having it: the consumer
// then uses its own default, which is the behaviour before the key existed.
//
// ADMIN_TWO_STEP_SIGNIN=1 (founder decision Q2): two-step sign-in for the console is on for a
// new install and stays off on an upgrade. The sidecar reads the key once, when it first
// stores the console security setting (sidecar/app/console_security.py); from then on the
// stored setting decides and a superadmin changes it in the console.
var NewInstallDefaultKeys = map[string]string{
	"ADMIN_TWO_STEP_SIGNIN": "1",
}
