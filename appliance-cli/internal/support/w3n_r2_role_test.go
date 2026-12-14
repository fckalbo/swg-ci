package support

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func supportRuntimeRoot(t *testing.T, mgmt, data, mgmtNIC, dataNIC string) {
	t.Helper()
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	dir := filepath.Join(root, "etc", "amastan")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	body := "SWG_MGMT_IP='" + mgmt + "'\nSWG_DATA_IP='" + data + "'\n"
	if mgmtNIC != "" {
		body += "SWG_MGMT_NIC='" + mgmtNIC + "'\n"
	}
	if dataNIC != "" {
		body += "SWG_DATA_NIC='" + dataNIC + "'\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "runtime.env"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "setup.done"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// W3-N-r4: RefusePlaneAddressChange reads NICs/mode from applied netplan.
	if mgmtNIC != "" && dataNIC != "" {
		mode := "linked"
		if mgmtNIC != dataNIC {
			mode = "isolated"
		}
		npDir := filepath.Join(root, "etc", "netplan")
		if err := os.MkdirAll(npDir, 0o755); err != nil {
			t.Fatal(err)
		}
		yaml := "" +
			"network:\n  version: 2\n  ethernets:\n" +
			"    " + mgmtNIC + ":\n      dhcp4: false\n      addresses:\n        - " + mgmt + "/24\n"
		if mode == "linked" {
			yaml += "        - " + data + "/24\n"
		} else {
			yaml += "    " + dataNIC + ":\n      dhcp4: false\n      addresses:\n        - " + data + "/24\n"
		}
		if err := os.WriteFile(filepath.Join(npDir, "99-amastan.yaml"), []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSupportValidateRefusesRoleCollapse(t *testing.T) {
	supportRuntimeRoot(t, "192.0.2.10", "198.51.100.10", "ens3", "ens4")
	if _, _, err := Validate([]string{"change-mgmt-address", "198.51.100.10/24"}); err == nil {
		t.Fatal("support must refuse management address equal to current data address")
	}
	if _, _, err := Validate([]string{"change-data-address", "192.0.2.10/24"}); err == nil {
		t.Fatal("support must refuse data address equal to current management address")
	}
	// Distinct addresses still pass CIDR + role checks.
	if _, _, err := Validate([]string{"change-mgmt-address", "192.0.2.20/24"}); err != nil {
		t.Fatalf("distinct management address must be accepted at Validate: %v", err)
	}
}

func TestSupportValidateRefusesIsolatedWrongNIC(t *testing.T) {
	supportRuntimeRoot(t, "192.0.2.10", "198.51.100.10", "ens3", "ens4")
	priv.SetAddressOnInterfaceForTest(func(nic, ip string) bool {
		return nic == "ens4" && ip == "192.0.2.55"
	})
	t.Cleanup(priv.ClearAddressOnInterfaceForTest)
	_, _, err := Validate([]string{"change-mgmt-address", "192.0.2.55/24"})
	if err == nil {
		t.Fatal("support must refuse a management address that is on the data NIC in isolated mode")
	}
	if !strings.Contains(err.Error(), "ens4") && !strings.Contains(strings.ToLower(err.Error()), "isolated") {
		t.Fatalf("refusal should name isolated/wrong NIC, got %v", err)
	}
	priv.SetAddressOnInterfaceForTest(func(nic, ip string) bool {
		return nic == "ens3" && ip == "198.51.100.55"
	})
	_, _, err = Validate([]string{"change-data-address", "198.51.100.55/24"})
	if err == nil {
		t.Fatal("support must refuse a data address that is on the management NIC in isolated mode")
	}
	if !strings.Contains(err.Error(), "ens3") && !strings.Contains(strings.ToLower(err.Error()), "isolated") {
		t.Fatalf("refusal should name isolated/wrong NIC, got %v", err)
	}
}
