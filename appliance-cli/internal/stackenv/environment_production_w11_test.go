package stackenv

import "testing"

// W11 A38b (CTO ruling W11 role table #13): a shipped box runs with ENVIRONMENT=production and
// SWG_APPLIANCE_MODE=1. GenerateSecrets writes both into a fresh stack env (secrets.go); they turn on
// the sidecar's production checks (API docs off, metrics auth on, no licence auto-activate).
func TestGenerateSecretsFreshEnvIsProductionAppliance(t *testing.T) {
	cases := map[string]SecretVars{
		"nil":         nil,
		"empty":       {},
		"keys empty":  {"ENVIRONMENT": "", "SWG_APPLIANCE_MODE": ""},
		"secret only": {"REDIS_PASSWORD": "kept-from-the-first-install"},
	}
	for name, existing := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := GenerateSecrets(existing, "10.0.0.1", "10.0.0.2")
			if err != nil {
				t.Fatal(err)
			}
			if got := out["ENVIRONMENT"]; got != "production" {
				t.Fatalf("ENVIRONMENT=%q, want production", got)
			}
			if got := out["SWG_APPLIANCE_MODE"]; got != "1" {
				t.Fatalf("SWG_APPLIANCE_MODE=%q, want 1", got)
			}
		})
	}
}

// Today's behaviour, pinned and not changed by W11: GenerateSecrets fills a key only when it is
// absent or empty, so an ENVIRONMENT already in the stack env is kept. Full apply then runtime-sets
// ENVIRONMENT=production (setup/fullapply.go runtimeSets; TestFullApplyRuntimeSetsEnvironmentProduction).
func TestGenerateSecretsKeepsAnExistingEnvironment(t *testing.T) {
	out, err := GenerateSecrets(SecretVars{"ENVIRONMENT": "development"}, "10.0.0.1", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if got := out["ENVIRONMENT"]; got != "development" {
		t.Fatalf("ENVIRONMENT=%q, want the existing development kept", got)
	}
	if got := out["SWG_APPLIANCE_MODE"]; got != "1" {
		t.Fatalf("SWG_APPLIANCE_MODE=%q, want 1 (absent, so filled)", got)
	}
}
