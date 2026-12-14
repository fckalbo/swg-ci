package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// The sidecar reads this key from the stack .env once, when it first stores the console
// security setting: 1 = two-step sign-in on (sidecar/app/console_security.py).
const twoStepKey = "ADMIN_TWO_STEP_SIGNIN"

func twoStepLines(t *testing.T, envPath string) []string {
	t.Helper()
	b, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), twoStepKey) {
			lines = append(lines, line)
		}
	}
	return lines
}

// stackStartWriters runs, on envPath, every write a stack start does to the stack .env
// (amastan-priv stack-dotenv-merge-missing: missing generated secrets, upgrade defaults, the
// per-service secrets files).
func stackStartWriters(t *testing.T, installRoot, envPath string) {
	t.Helper()
	env, err := stackenv.ParseDotenv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := stackenv.MergeMissingGeneratedSecrets(envPath, env["SWG_MGMT_IP"], env["SWG_DATA_IP"]); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stackenv.EnsureUpgradeDefaults(envPath); err != nil {
		t.Fatal(err)
	}
	if err := stackenv.WriteServiceSecretsFromDotenv(installRoot, envPath); err != nil {
		t.Fatal(err)
	}
}

// Founder decision Q2: two-step sign-in is on for a new install. Setup's apply creates the
// stack .env, so it is the one place that knows the install is new: it writes the switch, once.
// (The proof image of 1 Dec 2026 had no such line: the superadmin signed in with the password
// alone and GET /admin/console-security said false.)
func TestFullApplyOnANewInstallTurnsTwoStepSignInOn(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("a new install starts without a stack .env (stat: %v)", err)
	}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	env, err := stackenv.ParseDotenv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if env[twoStepKey] != "1" {
		t.Fatalf("new install: the stack .env has %s=%q, want 1 (two-step sign-in on)", twoStepKey, env[twoStepKey])
	}

	// The first stack start, and every later one, keeps it.
	stackStartWriters(t, stackenv.InstallRoot(), envPath)
	stackStartWriters(t, stackenv.InstallRoot(), envPath)
	// Setup applied again before it finished (the first stack start failed, a power cut):
	// the same install, the same single line.
	if err := os.Remove(filepath.Join(dir, "setup.done")); err != nil {
		t.Fatal(err)
	}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	if lines := twoStepLines(t, envPath); len(lines) != 1 || lines[0] != twoStepKey+"='1'" {
		t.Fatalf("after two stack starts and a second apply the .env has %q, want one line %s='1'", lines, twoStepKey)
	}
}

// The other direction of Q2: an appliance that already has a stack .env is not a new install.
// Nothing adds the switch to it: not a stack start, and not a Setup apply over that .env (an
// appliance whose Setup did not finish under an earlier release). It stays off until a
// superadmin turns it on in the console.
func TestNothingAddsTwoStepSignInToAnExistingStackEnv(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	existing := "REDIS_PASSWORD='kept-from-the-first-install'\nENVIRONMENT='production'\nSWG_MGMT_IP='10.0.0.1'\nSWG_DATA_IP='10.0.0.2'\n"
	if err := os.WriteFile(envPath, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	stackStartWriters(t, stackenv.InstallRoot(), envPath)
	if lines := twoStepLines(t, envPath); len(lines) != 0 {
		t.Fatalf("a stack start added %q to an existing appliance", lines)
	}

	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	stackStartWriters(t, stackenv.InstallRoot(), envPath)
	if lines := twoStepLines(t, envPath); len(lines) != 0 {
		t.Fatalf("a Setup apply over an existing stack .env added %q", lines)
	}
	env, err := stackenv.ParseDotenv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if env["REDIS_PASSWORD"] != "kept-from-the-first-install" {
		t.Fatal("the apply did not run over the existing .env (its generated secret is gone)")
	}
	_ = dir
}

// A value an operator put there is theirs: neither Setup nor a stack start changes it,
// whichever way it points.
func TestAnExistingTwoStepSignInValueIsKept(t *testing.T) {
	for _, value := range []string{"0", "1", ""} {
		t.Run("value "+value, func(t *testing.T) {
			d, _, envPath := fullapplyFixture(t)
			existing := "REDIS_PASSWORD='kept'\n" + twoStepKey + "=" + value + "\n"
			if err := os.WriteFile(envPath, []byte(existing), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
				t.Fatal(err)
			}
			stackStartWriters(t, stackenv.InstallRoot(), envPath)
			env, err := stackenv.ParseDotenv(envPath)
			if err != nil {
				t.Fatal(err)
			}
			got, present := env[twoStepKey]
			if value == "" {
				// An emptied line reads as off in the sidecar; nothing may fill it with 1.
				if got != "" {
					t.Fatalf("an empty %s became %q", twoStepKey, got)
				}
				return
			}
			if !present || got != value {
				t.Fatalf("%s=%s became %q (present=%v)", twoStepKey, value, got, present)
			}
		})
	}
}
