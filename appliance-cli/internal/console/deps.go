package console

import (
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/modules"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/pamauth"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
)

// Dependencies wraps status collection plus console-only inputs (e.g. hostname).
type Dependencies struct {
	Status   status.Dependencies
	Hostname func() string
	// HookExec forces Collect to use Status.Exec (tests simulate hung docker).
	HookExec bool
	// SessionGuard builds the console lock guard (tests inject fakes).
	SessionGuard func() *sessionlock.Guard
	// RunSelfTest runs the appliance self-test (menu 2); nil means selftest.RunAppliance.
	RunSelfTest func(root, stateDir string) (selftest.Report, error)
	// GoblinEnvPath is the rendered Goblin settings file that carries the
	// RAM-derived GOBLIN_MAX_SESSIONS (root-only; written by goblin-render-env).
	GoblinEnvPath string
	// SetAdminName changes the Admin UI name (menu 3); nil means SetAdminName
	// (amastan-priv admin-name-set). Tests inject a recorder.
	SetAdminName func(name string) error
	// Support access (menu 4). nil means the real appliance id file,
	// breakglass.ReadStatus and amastan-breakglass install-usb / revoke.
	ApplianceID       func() string
	SupportStatus     func(now time.Time) (*breakglass.StatusReport, error)
	SupportInstallUSB func() error
	SupportClose      func() error
	// AI guard (menu 5). nil ModulesRunner means modules.PrivRunner (amastan-priv); InstallRoot ""
	// means the install root. Tests inject a fake runner.
	ModulesRunner modules.Runner
	InstallRoot   string
}

// DefaultGoblinEnvPath is where amastan-priv goblin-render-env renders Goblin's
// settings on the appliance (stackenv.GoblinProductionDir).
var DefaultGoblinEnvPath = filepath.Join(stackenv.GoblinProductionDir, "appliance.env")

func defaultRunSelfTest(root, stateDir string) (selftest.Report, error) {
	return selftest.RunAppliance(selftest.RunOptions{Root: root, StateDir: stateDir})
}

func defaultRecoveryPath() string {
	return diskencrypt.ResolveRecoveryHashPath()
}

func defaultSessionGuard() *sessionlock.Guard {
	return sessionlock.NewGuard(
		sessionlock.SystemClock{},
		// The console password Setup stored (argon2id), then PAM where a helper exists.
		sessionlock.ChainVerifier{
			sessionlock.FilePasswordVerifier{Path: diskencrypt.ResolveConsolePasswordHashPath()},
			pamauth.NewHelperVerifier(pamauth.DefaultHelperPath()),
		},
		sessionlock.FileRecoveryVerifier{Path: defaultRecoveryPath()},
	)
}

// DefaultDependencies returns production defaults (hostname from the OS).
func DefaultDependencies() Dependencies {
	return Dependencies{
		Status: status.DefaultDependencies(),
		Hostname: func() string {
			name, err := os.Hostname()
			if err != nil {
				return ""
			}
			return strings.TrimSpace(name)
		},
		SessionGuard:  defaultSessionGuard,
		RunSelfTest:   defaultRunSelfTest,
		GoblinEnvPath: DefaultGoblinEnvPath,
	}
}
