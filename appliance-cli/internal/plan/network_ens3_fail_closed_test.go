package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// W3-P: empty MgmtNIC must fail closed (no hardcoded ens3).

func TestRenderNetplanEmptyMgmtNICMustNotHardcodeEns3(t *testing.T) {
	y, err := RenderNetplanYAML(Desired{MgmtAddr: "192.0.2.11/24", DataAddr: "192.0.2.10/24"})
	if err == nil {
		t.Fatalf("empty MgmtNIC must fail closed, got yaml:\n%s", y)
	}
	if strings.Contains(y, "ens3") {
		t.Fatalf("empty MgmtNIC must fail closed (no ens3 default), got yaml:\n%s", y)
	}
	if strings.TrimSpace(y) != "" {
		t.Fatalf("empty MgmtNIC must yield no netplan body, got:\n%s", y)
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "mgmt") && !strings.Contains(low, "management") {
		t.Fatalf("error should name management NIC: %v", err)
	}
}

func TestRenderNetplanWhitespaceMgmtNICMustNotHardcodeEns3(t *testing.T) {
	y, err := RenderNetplanYAML(Desired{MgmtNIC: "   ", MgmtAddr: "192.0.2.11/24"})
	if err == nil {
		t.Fatal("whitespace-only MgmtNIC must fail closed")
	}
	if strings.Contains(y, "ens3") {
		t.Fatalf("whitespace MgmtNIC must not fall back to ens3:\n%s", y)
	}
}

func TestWriteNetworkStagingRefusesEmptyMgmtNIC(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(func() { diskencrypt.SetDisposableMarkerPathForTest("") })

	state := t.TempDir()
	t.Setenv("AMASTAN_APPLY_STATEDIR", state)
	err := WriteNetworkStaging(Desired{MgmtAddr: "192.0.2.11/24"})
	if err == nil {
		t.Fatal("WriteNetworkStaging must refuse empty MgmtNIC")
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(err.Error(), "ens3") {
		t.Fatalf("must not mention ens3: %v", err)
	}
	if !strings.Contains(low, "mgmt") && !strings.Contains(low, "management") && !strings.Contains(low, "nic") {
		t.Fatalf("refusal must name the missing management NIC: %v", err)
	}
}
