package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func TestValidatePlaneAddressCIDR(t *testing.T) {
	if err := validatePlaneAddressCIDR("192.0.2.20/24"); err != nil {
		t.Fatalf("valid cidr: %v", err)
	}
	if err := validatePlaneAddressCIDR("0.0.0.0/24"); err == nil {
		t.Fatal("0.0.0.0 must be refused")
	}
	if err := validatePlaneAddressCIDR("127.0.0.1/24"); err == nil {
		t.Fatal("loopback must be refused")
	}
	if err := validatePlaneAddressCIDR("10.0.0.5"); err == nil {
		t.Fatal("address without /prefix must be refused")
	}
	// CTO Wave 3 self-audit: a /0 prefix puts every address on-link; never a plane.
	if err := validatePlaneAddressCIDR("192.0.2.20/0"); err == nil {
		t.Fatal("a /0 prefix must be refused")
	}
}

func TestChangeAddressVerbsParse(t *testing.T) {
	if err := priv.Parse(priv.VerbChangeMgmtAddress, []string{"192.0.2.20/24"}); err != nil {
		t.Fatal(err)
	}
	if err := priv.Parse(priv.VerbChangeDataAddress, []string{"198.51.100.20/24"}); err != nil {
		t.Fatal(err)
	}
	if err := priv.Parse(priv.VerbChangeDataAddress, []string{"0.0.0.0/24"}); err == nil {
		t.Fatal("0.0.0.0 must be refused at Parse")
	}
}

func TestChangeAddressDryRun(t *testing.T) {
	restoreEnvAfterRun(t)
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_DRY", "1")
	if code := run([]string{"change-data-address", "198.51.100.20/24"}); code != 0 {
		t.Fatalf("dry-run change-data-address exit %d", code)
	}
}

func TestMgmtFirewallRefusalPointsToSupportMenu(t *testing.T) {
	src, err := os.ReadFile("live.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if !strings.Contains(text, "support menu") {
		t.Fatal("live.go refusal for a closed management plane must point to the support menu")
	}
	if strings.Contains(text, "reachable only from the console (") {
		t.Fatal("refusal must not send the operator only to the console")
	}
}
