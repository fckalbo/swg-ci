package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func stagingEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_APPLY_STATEDIR", filepath.Join(dir, "statedir"))
	// Production staging pins by MAC; give goldenDesired NICs a sysfs address.
	sys := filepath.Join(dir, "sys", "class", "net")
	for _, nic := range []string{"ens3", "ens4"} {
		if err := os.MkdirAll(filepath.Join(sys, nic), 0o755); err != nil {
			t.Fatal(err)
		}
		mac := "52:54:00:11:22:33"
		if nic == "ens4" {
			mac = "52:54:00:44:55:66"
		}
		if err := os.WriteFile(filepath.Join(sys, nic, "address"), []byte(mac+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	SetNetplanSysfsRootForTest(sys)
	t.Cleanup(ResetNetplanSysfsRootForTest)
}

func TestApplyOrderNetworkLastAndRollback(t *testing.T) {
	stagingEnv(t)
	d := goldenDesired()
	d.FailMode = "closed"
	d.StartPolicy = "recommended"
	r := &FakeRunner{}
	applied, err := Apply(Current{}, d, r)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) == 0 || applied[len(applied)-1] != "netplan-apply" {
		t.Fatalf("netplan-apply must be last success: %v", applied)
	}
	var idxWrite, idxApply int
	for i, c := range r.Calls {
		if c.Verb == "netplan-write" {
			idxWrite = i
		}
		if c.Verb == "netplan-apply" {
			idxApply = i
		}
	}
	if idxWrite == 0 || idxApply <= idxWrite {
		t.Fatalf("write then apply: %+v", r.Calls)
	}
	fail := &FakeRunner{FailGateway: true}
	_, err = Apply(Current{}, d, fail)
	if err == nil || (!strings.Contains(err.Error(), "rolled back") && !strings.Contains(err.Error(), "netplan-apply")) {
		t.Fatalf("want rollback err, got %v", err)
	}
	if fail.RollbackCalls != 1 {
		t.Fatalf("rollback calls=%d", fail.RollbackCalls)
	}
}

func TestApplySkipsNetplanWhenUnchanged(t *testing.T) {
	d := goldenDesired()
	cur := Current{
		Hostname: d.Hostname, Timezone: d.Timezone, NTP: d.NTP,
		NetMode: d.NetMode, MgmtNIC: d.MgmtNIC, DataNIC: d.DataNIC,
		MgmtAddr: d.MgmtAddr, DataAddr: d.DataAddr, Gateway: d.Gateway,
	}
	r := &FakeRunner{}
	applied, err := Apply(cur, d, r)
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range applied {
		if strings.HasPrefix(verb, "netplan") || verb == "probe-gateway" {
			t.Fatalf("unexpected network verb %s when unchanged", verb)
		}
	}
}

func TestApplyRollbackOnHostnameFailure(t *testing.T) {
	stagingEnv(t)
	d := goldenDesired()
	r := &FakeRunner{FailAtVerb: "set-hostname"}
	_, err := Apply(Current{}, d, r)
	if err == nil || !strings.Contains(err.Error(), "set-hostname") {
		t.Fatal(err)
	}
}

func TestApplySeedsFailClosedAndRecommended(t *testing.T) {
	stagingEnv(t)
	d := goldenDesired()
	d.FailMode = "closed"
	d.StartPolicy = "recommended"
	r := &FakeRunner{}
	if _, err := Apply(Current{}, d, r); err != nil {
		t.Fatal(err)
	}
	joined := ""
	for _, c := range r.Calls {
		if c.Verb == "runtime-set" && len(c.Args) > 0 {
			joined += c.Args[0] + "\n"
		}
	}
	if !strings.Contains(joined, "FAIL_MODE=closed") || !strings.Contains(joined, "START_POLICY=recommended") {
		t.Fatal(joined)
	}
}
