package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const twoStepKey = "ADMIN_TWO_STEP_SIGNIN"

func twoStepInStackEnv(t *testing.T, opt string) (value string, present bool) {
	t.Helper()
	env, err := stackenv.ParseDotenv(filepath.Join(opt, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	value, present = env[twoStepKey]
	return value, present
}

// Founder decision Q2, through the privileged verbs an appliance really runs.
// New install: stack-dotenv-install (Setup's apply) creates the stack .env and with it the
// two-step switch, on. The stack starts that follow (stack-dotenv-merge-missing) keep it.
func TestStackDotenvInstallOnANewInstallTurnsTwoStepSignInOn(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available (JWT keypair)")
	}
	opt := serviceSecretsLiveRoot(t, false, "")
	// A missing staging file parses as no variables: the verb still creates the stack .env.
	if err := liveStackDotenvInstall("/run/amastan/amastan-priv-two-step-test.missing"); err != nil {
		t.Fatal(err)
	}
	if v, _ := twoStepInStackEnv(t, opt); v != "1" {
		t.Fatalf("new install: %s=%q in the stack .env, want 1", twoStepKey, v)
	}
	for i := 0; i < 2; i++ {
		if err := liveStackDotenvMergeMissing(); err != nil {
			t.Fatal(err)
		}
	}
	if v, _ := twoStepInStackEnv(t, opt); v != "1" {
		t.Fatalf("after two stack starts: %s=%q, want 1", twoStepKey, v)
	}
}

// Upgrade: the appliance has a stack .env without the switch. No stack start adds it, so the
// sidecar keeps two-step sign-in off until a superadmin turns it on.
func TestStackStartNeverAddsTwoStepSignInToAnExistingAppliance(t *testing.T) {
	opt := serviceSecretsLiveRoot(t, true,
		"REDIS_PASSWORD='fixture-redis'\nENVIRONMENT='production'\nSWG_MGMT_IP='10.0.0.1'\nSWG_DATA_IP='10.0.0.2'\n")
	for i := 0; i < 2; i++ {
		if err := liveStackDotenvMergeMissing(); err != nil {
			t.Fatal(err)
		}
	}
	env, err := stackenv.ParseDotenv(filepath.Join(opt, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	// The verb did its work on this .env (it added the missing generated secrets).
	if len(env["AUDIT_CHAIN_SIGNING_KEY"]) < 32 {
		t.Fatal("stack-dotenv-merge-missing did not run over the existing .env")
	}
	if v, present := env[twoStepKey]; present {
		t.Fatalf("a stack start wrote %s=%q to an existing appliance", twoStepKey, v)
	}
}

// An appliance whose Setup did not finish under an earlier release has a stack .env and no
// setup.done. A staging file that asks for the switch does not get it written either: only the
// write that creates the stack .env adds it.
func TestStackDotenvInstallNeverAddsTwoStepSignInToAnExistingStackEnv(t *testing.T) {
	opt := serviceSecretsLiveRoot(t, false, "REDIS_PASSWORD='fixture-redis'\n")
	vars := stackenv.SecretVars{twoStepKey: "1", "SWG_MGMT_IP": "10.0.0.1"}
	// The verb's own writer, with what a staging file would carry (the test cannot write
	// under /run/amastan, the only place the verb reads staging files from).
	if err := stackenv.InstallDotenv(vars); err != nil {
		t.Fatal(err)
	}
	if v, present := twoStepInStackEnv(t, opt); present {
		t.Fatalf("an install over an existing stack .env wrote %s=%q", twoStepKey, v)
	}
	env, _ := stackenv.ParseDotenv(filepath.Join(opt, ".env"))
	if env["SWG_MGMT_IP"] != "10.0.0.1" || env["REDIS_PASSWORD"] != "fixture-redis" {
		t.Fatal("the install did not merge into the existing .env")
	}
	if _, err := os.Stat(filepath.Join(opt, ".env.prev")); err != nil {
		t.Fatalf("the existing .env was not backed up first: %v", err)
	}
}
