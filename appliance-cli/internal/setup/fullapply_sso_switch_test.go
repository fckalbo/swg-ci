package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// installArgvRecordingDocker puts a fake docker in place that records the argv of every
// `compose … config` call (the validation Setup runs) and the SWG_SSO_ENABLED line of the
// project .env at that moment.
func installArgvRecordingDocker(t *testing.T, dir string) string {
	t.Helper()
	binDir := filepath.Join(dir, "fakebin-argv")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "compose-config-argv.log")
	script := fmt.Sprintf(`#!/bin/sh
is_config=0
for a in "$@"; do
  if [ "$a" = "config" ]; then is_config=1; fi
done
if [ "$1" != "compose" ] || [ "$is_config" = 0 ]; then exit 0; fi
echo "argv: $*" >>%q
exit 0
`, log)
	fake := filepath.Join(binDir, "docker")
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_DOCKER_BIN", fake)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func runtimeSetValue(t *testing.T, runner *plan.FakeRunner, key string) string {
	t.Helper()
	value, found := "", false
	for _, c := range runner.Calls {
		if c.Verb != "runtime-set" || len(c.Args) != 1 {
			continue
		}
		if k, v, _ := strings.Cut(c.Args[0], "="); k == key {
			value, found = v, true
		}
	}
	if !found {
		t.Fatalf("Setup apply did not store %s (runtime-set)", key)
	}
	return value
}

func hasSSOProfile(cmd string) bool {
	return strings.Contains(" "+cmd+" ", " --profile sso ")
}

// Setup's apply builds the compose command after the switch of this apply is known: what it
// validates (the argv and the .env) and what it stores (SWG_COMPOSE_CMD, SWG_SSO_ENABLED in
// runtime.env and .env) all say the same thing. A first apply with a directory chosen
// validates the Keycloak services (the sso profile); one that skips the directory does not.
// The ambient SWG_SSO_ENABLED of the process says the opposite each time and must not matter.
func TestFullApplyComposeCommandFollowsTheSwitchOfThisApply(t *testing.T) {
	cases := []struct {
		name      string
		directory DirectoryDraft
		ambient   string
		wantSSO   string
	}{
		{"directory chosen", DirectoryDraft{URL: "ldaps://dc.fixture.example:636", BaseDN: "dc=fixture,dc=example"}, "0", "1"},
		{"directory skipped", DirectoryDraft{Skipped: true}, "1", "0"},
		{"directory step left empty", DirectoryDraft{}, "1", "0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, dir, envPath := fullapplyFixture(t)
			d.Directory = c.directory
			t.Setenv("SWG_SSO_ENABLED", c.ambient)
			log := installArgvRecordingDocker(t, dir)
			runner := &plan.FakeRunner{}

			if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
				t.Fatal(err)
			}

			wantProfile := c.wantSSO == "1"
			// What was validated.
			calls, err := os.ReadFile(log)
			if err != nil {
				t.Fatalf("compose config was never called: %v", err)
			}
			lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
			for _, line := range lines {
				if hasSSOProfile(line) != wantProfile {
					t.Fatalf("validated argv has sso profile=%v, want %v: %s", hasSSOProfile(line), wantProfile, line)
				}
			}
			// What was stored.
			if got := runtimeSetValue(t, runner, "SWG_SSO_ENABLED"); got != c.wantSSO {
				t.Fatalf("runtime.env SWG_SSO_ENABLED=%q, want %q", got, c.wantSSO)
			}
			stored := runtimeSetValue(t, runner, "SWG_COMPOSE_CMD")
			if hasSSOProfile(stored) != wantProfile {
				t.Fatalf("stored SWG_COMPOSE_CMD has sso profile=%v with SWG_SSO_ENABLED=%s: %s", hasSSOProfile(stored), c.wantSSO, stored)
			}
			env, err := stackenv.ParseDotenv(envPath)
			if err != nil {
				t.Fatal(err)
			}
			if env["SWG_SSO_ENABLED"] != c.wantSSO {
				t.Fatalf(".env SWG_SSO_ENABLED=%q, want %q", env["SWG_SSO_ENABLED"], c.wantSSO)
			}
		})
	}
}

// A second attempt of Setup with another choice (the first one failed, or the operator went
// back): the .env of the first attempt must not keep its switch while the command and
// runtime.env follow the new one.
func TestFullApplyAgainWithAnotherDirectoryChoiceMovesTheDotenvSwitch(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	log := installArgvRecordingDocker(t, dir)

	d.Directory = DirectoryDraft{Skipped: true}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	env, err := stackenv.ParseDotenv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if env["SWG_SSO_ENABLED"] != "0" {
		t.Fatalf("first apply: .env SWG_SSO_ENABLED=%q", env["SWG_SSO_ENABLED"])
	}
	firstDBPassword := env["KEYCLOAK_DB_PASSWORD"]
	if err := os.Remove(filepath.Join(dir, "setup.done")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}

	d.Directory = DirectoryDraft{URL: "ldaps://dc.fixture.example:636", BaseDN: "dc=fixture,dc=example"}
	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	env, err = stackenv.ParseDotenv(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if env["SWG_SSO_ENABLED"] != "1" {
		t.Fatalf("second apply with a directory: .env still has SWG_SSO_ENABLED=%q", env["SWG_SSO_ENABLED"])
	}
	if firstDBPassword == "" || env["KEYCLOAK_DB_PASSWORD"] != firstDBPassword {
		t.Fatal("the second apply changed a generated secret (only the switch belongs to the apply)")
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("compose config was not called by the second apply: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if !hasSSOProfile(line) {
			t.Fatalf("second apply validated without the sso profile: %s", line)
		}
	}
	if !hasSSOProfile(runtimeSetValue(t, runner, "SWG_COMPOSE_CMD")) || runtimeSetValue(t, runner, "SWG_SSO_ENABLED") != "1" {
		t.Fatal("second apply stored a command or a switch without SSO")
	}
}
