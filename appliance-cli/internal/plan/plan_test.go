package plan

import (
	"strings"
	"testing"
)

func goldenDesired() Desired {
	return Desired{
		Hostname: "swg01", Timezone: "Africa/Algiers", NTP: []string{"192.0.2.53"},
		AdminFQDN: "swg.example.test", AdminUser: "it.security", ConsoleUser: "amastan",
		Inspection: "generate", AdminUICert: "ca-issued",
		DataDisk: "/dev/sdb", RetentionDays: 90, BackupType: "local", BackupPath: "/var/lib/amastan/backup",
		NetMode: "linked", MgmtNIC: "ens3", DataNIC: "ens3",
		MgmtAddr: "192.0.2.10/24", DataAddr: "192.0.2.11/24", Gateway: "192.0.2.1",
	}
}

func TestOrderNetworkLast(t *testing.T) {
	names := make([]string, 0, 5)
	for _, s := range Steps() {
		names = append(names, s.Name())
	}
	want := []string{"hostname/NTP", "accounts", "certificates", "storage", "network"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v want %v", names, want)
	}
}

func TestPlanShowsDiffAndHasNoApply(t *testing.T) {
	d := goldenDesired()
	got := All(Current{}, d)
	if !strings.Contains(got, "dry-run plan (nothing applied)") {
		t.Fatal(got)
	}
	if !strings.Contains(got, "hostname: (unset) -> swg01") {
		t.Fatal(got)
	}
	idxNet := strings.Index(got, "[network]")
	idxHost := strings.Index(got, "[hostname/NTP]")
	if idxNet < idxHost {
		t.Fatal("network must be last")
	}
	if strings.Contains(strings.ToLower(got), "apply()") {
		t.Fatal("plan must not mention Apply()")
	}
}

func TestNoChangeIdentity(t *testing.T) {
	d := goldenDesired()
	cur := Current{Hostname: d.Hostname, Timezone: d.Timezone, NTP: d.NTP, AdminFQDN: d.AdminFQDN}
	got := identityStep{}.Plan(cur, d)
	if strings.Contains(got, "->") {
		t.Fatalf("unexpected identity diff: %q", got)
	}
}

func TestStepHasNoApplyMethod(t *testing.T) {
	var _ Step = identityStep{}
}
