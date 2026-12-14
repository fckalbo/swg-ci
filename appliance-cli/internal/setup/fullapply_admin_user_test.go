package setup

import (
	"os"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
)

// rc10: the Admin UI logs in through the sidecar's local account, whose name
// compose hard-coded to "admin"; the name chosen in Setup was never written.
func TestFullApplyWritesSetupAdminUsername(t *testing.T) {
	d, _, envPath := fullapplyFixture(t)
	d.Accounts.AdminUser = "it.security"
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "ADMIN_USERNAME='it.security'") {
		t.Fatalf("ADMIN_USERNAME from Setup not written to .env:\n%s", b)
	}
}
