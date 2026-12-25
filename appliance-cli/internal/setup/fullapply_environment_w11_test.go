package setup

import (
	"os"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
)

// W11 A38b (CTO ruling W11 role table #13): Setup's full apply stores ENVIRONMENT=production in the
// box's runtime env (fullapply.go runtimeSets), whatever the process environment says and whatever
// an earlier stack .env holds (GenerateSecrets keeps an existing value; see stackenv
// TestGenerateSecretsKeepsAnExistingEnvironment).
func TestFullApplyRuntimeSetsEnvironmentProduction(t *testing.T) {
	cases := []struct {
		name     string
		existing string
		ambient  string
	}{
		{"fresh install", "", ""},
		{"ambient development", "", "development"},
		{"existing .env development", "REDIS_PASSWORD='kept-from-the-first-install'\nENVIRONMENT='development'\nSWG_MGMT_IP='10.0.0.1'\nSWG_DATA_IP='10.0.0.2'\n", "development"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, _, envPath := fullapplyFixture(t)
			if c.existing != "" {
				if err := os.WriteFile(envPath, []byte(c.existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("ENVIRONMENT", c.ambient)
			runner := &plan.FakeRunner{}
			if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
				t.Fatal(err)
			}
			if got := runtimeSetValue(t, runner, "ENVIRONMENT"); got != "production" {
				t.Fatalf("runtime-set ENVIRONMENT=%q, want production", got)
			}
		})
	}
}
