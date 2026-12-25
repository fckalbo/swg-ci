package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// seedPlaneRuntime writes mgmt/data addresses under the live-root runtime.env
// (and the selftest fallback path LoadRuntimeEnv still probes under a test live root).
// When NICs are provided it also writes applied 99-amastan.yaml (Setup's durable
// record); post-Setup address change reads NICs/mode from that file, not from env.
func seedPlaneRuntime(t *testing.T, root, mgmt, data, mgmtNIC, dataNIC string) {
	t.Helper()
	body := "SWG_MGMT_IP='" + mgmt + "'\nSWG_DATA_IP='" + data + "'\n"
	if mgmtNIC != "" {
		body += "SWG_MGMT_NIC='" + mgmtNIC + "'\n"
	}
	if dataNIC != "" {
		body += "SWG_DATA_NIC='" + dataNIC + "'\n"
	}
	for _, dir := range []string{
		filepath.Join(root, "etc", "amastan"),
		filepath.Join(root, "config", "dynamic"),
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "runtime.env"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	npPath := filepath.Join(root, "etc", "netplan", "99-amastan.yaml")
	if mgmtNIC != "" && dataNIC != "" {
		mode := "linked"
		if mgmtNIC != dataNIC {
			mode = "isolated"
		}
		y, err := plan.RenderNetplanYAML(plan.Desired{
			NetMode:  mode,
			MgmtNIC:  mgmtNIC,
			DataNIC:  dataNIC,
			MgmtAddr: mgmt + "/24",
			DataAddr: data + "/24",
			Gateway:  "192.0.2.1",
		})
		if err != nil {
			t.Fatal(err)
		}
		writeAppliedNetplan(t, root, y)
	} else {
		// No NICs: clear any prior applied netplan so production-empty env fails closed.
		_ = os.Remove(npPath)
	}
}

func changeAddressFixture(t *testing.T) string {
	t.Helper()
	root := livePrivTestRoot(t)
	stateDir := filepath.Join(root, "run", "amastan")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_APPLY_STATEDIR", stateDir)
	markSetupDone(t, root)
	// W4-HW-a MAC fail-closed: WriteNetworkStaging looks up sysfs address files.
	// Fixture only — point plan.SetNetplanSysfsRootForTest at a temp tree with
	// address files for the NICs these change-address tests use (do not change
	// their assertions).
	sys := filepath.Join(root, "sys", "class", "net")
	for nic, mac := range map[string]string{
		"ens3":   "52:54:00:11:22:33",
		"ens4":   "52:54:00:44:55:66",
		"enp1s0": "52:54:00:01:00:01",
		"enp8s0": "52:54:00:08:00:08",
	} {
		if err := os.MkdirAll(filepath.Join(sys, nic), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sys, nic, "address"), []byte(mac+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan.SetNetplanSysfsRootForTest(sys)
	t.Cleanup(plan.ResetNetplanSysfsRootForTest)
	seedPlaneRuntime(t, root, "192.0.2.10", "198.51.100.10", "ens3", "ens4")
	testStackRestarter = func() error { return nil }
	t.Cleanup(func() { testStackRestarter = nil })
	return root
}

// W3-N-r2 P2: after a successful management or data address change, re-apply the host
// firewall the same way Setup does (host-firewall-apply: apply --wait 15, no --keep-mgmt-open).
func TestChangeAddressPathsReapplyHostFirewallLikeSetup(t *testing.T) {
	restoreEnvAfterRun(t)
	for _, tc := range []struct {
		verb  string
		cidr  string
		plane string
	}{
		{"change-mgmt-address", "192.0.2.20/24", "mgmt"},
		{"change-data-address", "198.51.100.20/24", "data"},
	} {
		t.Run(tc.plane, func(t *testing.T) {
			_ = changeAddressFixture(t)
			var setupStyle [][]string
			testHostFirewall = func(_ string, args []string) (int, string) {
				// Setup's host-firewall-apply: apply --wait 15 (no --keep-mgmt-open).
				if len(args) >= 1 && args[0] == "apply" && !containsArg(args, "--keep-mgmt-open") {
					setupStyle = append(setupStyle, append([]string{}, args...))
				}
				return 0, ""
			}
			t.Cleanup(func() { testHostFirewall = nil })
			if code := run([]string{tc.verb, tc.cidr}); code != 0 {
				t.Fatalf("%s exit %d", tc.verb, code)
			}
			if len(setupStyle) == 0 {
				t.Fatalf("%s must call host-firewall-apply (Setup style: apply --wait, no --keep-mgmt-open)", tc.verb)
			}
		})
	}
}

// W3-N-r2 role refusal: never collapse management and data onto the same address.
func TestChangeAddressRefusesRoleCollapse(t *testing.T) {
	restoreEnvAfterRun(t)
	root := changeAddressFixture(t)
	seedPlaneRuntime(t, root, "192.0.2.10", "198.51.100.10", "ens3", "ens4")
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })

	if code := run([]string{"change-mgmt-address", "198.51.100.10/24"}); code == 0 {
		t.Fatal("change-mgmt-address must refuse the current data address")
	}
	if code := run([]string{"change-data-address", "192.0.2.10/24"}); code == 0 {
		t.Fatal("change-data-address must refuse the current management address")
	}
}

// W3-N-r2: in isolated mode, refuse an address that is already on the other plane's NIC.
func TestChangeAddressRefusesIsolatedWrongNIC(t *testing.T) {
	restoreEnvAfterRun(t)
	root := changeAddressFixture(t)
	seedPlaneRuntime(t, root, "192.0.2.10", "198.51.100.10", "ens3", "ens4")
	priv.SetAddressOnInterfaceForTest(func(nic, ip string) bool {
		// Proposed mgmt address 192.0.2.55 is currently on the data NIC.
		return nic == "ens4" && ip == "192.0.2.55"
	})
	t.Cleanup(priv.ClearAddressOnInterfaceForTest)
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })

	if code := run([]string{"change-mgmt-address", "192.0.2.55/24"}); code == 0 {
		t.Fatal("isolated mode must refuse a management address that is on the data NIC")
	}
	priv.SetAddressOnInterfaceForTest(func(nic, ip string) bool {
		return nic == "ens3" && ip == "198.51.100.55"
	})
	if code := run([]string{"change-data-address", "198.51.100.55/24"}); code == 0 {
		t.Fatal("isolated mode must refuse a data address that is on the management NIC")
	}
}

// Packaging refusal must point at the support menu, not the console (W3-N-r2 P3).
func TestPackagingFirewallRefusalPointsToSupportMenu(t *testing.T) {
	path := filepath.Join("..", "..", "..", "packaging", "host", "firewall", "amastan-host-firewall.sh")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if strings.Contains(text, "Change the management address from the console") {
		t.Fatal("amastan-host-firewall.sh must not send operators only to the console")
	}
	if !strings.Contains(text, "support menu") || !strings.Contains(text, "change-mgmt-address") {
		t.Fatal("amastan-host-firewall.sh refusal must name the support menu change-mgmt-address verb")
	}
}
