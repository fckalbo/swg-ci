package priv

import (
	"strings"
	"testing"
)

func TestParseAllowsKnownVerbs(t *testing.T) {
	cases := []struct {
		verb string
		args []string
	}{
		{VerbSetHostname, []string{"swg01"}},
		{VerbSetTimezone, []string{"Africa/Algiers"}},
		{VerbSetNTP, []string{"10.20.0.10", "10.20.0.11"}},
		{VerbRuntimeSet, []string{"START_POLICY=recommended"}},
		{VerbRuntimeSet, []string{"FAIL_MODE=open"}},
		{VerbNetplanWrite, []string{"/etc/netplan/99-amastan.yaml"}},
		{VerbNetplanApply, []string{"/etc/netplan/99-amastan.yaml"}},
		{VerbNetplanRollback, []string{"/etc/netplan/99-amastan.yaml"}},
		{VerbProbeGateway, []string{"192.0.2.1"}},
		{VerbUserEnsure, []string{"amastan"}},
		{VerbDiskEnrolStep, []string{"reencrypt"}},
		{VerbDiskEnrolStep, []string{"verify-finalized"}},
		{VerbDiskStatus, nil},
	}
	for _, c := range cases {
		if err := Parse(c.verb, c.args); err != nil {
			t.Fatalf("%s %v: %v", c.verb, c.args, err)
		}
	}
}

func TestParseRejectsShellAndUnknown(t *testing.T) {
	if Parse(VerbSetHostname, []string{"swg01;id"}) == nil {
		t.Fatal("metachar")
	}
	if Parse("bash", []string{"-c", "id"}) == nil {
		t.Fatal("unknown verb")
	}
	if Parse(VerbRuntimeSet, []string{"PATH=/tmp"}) == nil {
		t.Fatal("disallowed key")
	}
	if Parse(VerbNetplanWrite, []string{"/tmp/evil.yaml"}) == nil {
		t.Fatal("path")
	}
	if Parse(VerbProbeGateway, []string{"0.0.0.0"}) == nil {
		t.Fatal("0.0.0.0 gateway")
	}
}

func TestRuntimeSetAcceptsModuleLists(t *testing.T) {
	for _, key := range []string{"AMASTAN_COMMUNITY_MODULES", "SWG_MODULES_ENABLED"} {
		for _, v := range []string{"none", "core,ai_guard", "core,ai-edge,dlp"} {
			if err := Parse(VerbRuntimeSet, []string{key + "=" + v}); err != nil {
				t.Fatalf("%s=%s: %v", key, v, err)
			}
		}
		for _, v := range []string{"core;rm", "core,$(x)", "core\nrm", "Core", "core,", ",core", "core,,dlp", "a b", strings.Repeat("a", 33)} {
			if Parse(VerbRuntimeSet, []string{key + "=" + v}) == nil {
				t.Fatalf("%s=%q must be refused", key, v)
			}
		}
	}
	long := strings.TrimSuffix(strings.Repeat("m,", 33), ",")
	if ValidateRuntimeValue("SWG_MODULES_ENABLED", long) == nil {
		t.Fatal("33 modules must be refused")
	}
}

func TestStackRestartTakesNoArguments(t *testing.T) {
	if err := Parse(VerbStackRestart, nil); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"amastan-stack"}, {"x;rm"}, {""}, {"core,$(x)"}, {"a\nb"}} {
		if Parse(VerbStackRestart, args) == nil {
			t.Fatalf("%q must be refused", args)
		}
	}
	found := false
	for _, v := range AllVerbNames() {
		found = found || v == VerbStackRestart
	}
	if !found {
		t.Fatal("stack-restart missing from AllVerbNames")
	}
}

// W1-D (F-004): Setup loads the host firewall through amastan-priv; the verb takes nothing
// from the caller (the script reads the addresses Setup wrote to runtime.env).
func TestHostFirewallApplyAllowlistedWithoutArguments(t *testing.T) {
	if VerbHostFirewallApply != "host-firewall-apply" {
		t.Fatalf("verb name %q", VerbHostFirewallApply)
	}
	if err := Parse(VerbHostFirewallApply, nil); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"apply"}, {"--dry-run"}, {"verify"}, {"10.0.2.15"}, {"x;rm"}, {""}} {
		if Parse(VerbHostFirewallApply, args) == nil {
			t.Fatalf("%q must be refused", args)
		}
	}
	found := false
	for _, v := range AllVerbNames() {
		found = found || v == VerbHostFirewallApply
	}
	if !found {
		t.Fatal("host-firewall-apply missing from AllVerbNames")
	}
}

// CTO ruling Q4: Setup stages the PBKDF2 hash of the console password; the verb takes only
// a staging path under /run/amastan.
func TestGrubPasswordInstallTakesOneStagingPath(t *testing.T) {
	if err := Parse(VerbGrubPasswordInstall, []string{"/run/amastan/grub-password.staging"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"/etc/grub.d/01_amastan_users"}, {"/run/amastan/x", "y"}, {"grub.pbkdf2.sha512.10000.AA.BB"}, {"/run/amastan/x;id"}} {
		if Parse(VerbGrubPasswordInstall, args) == nil {
			t.Fatalf("%q must be refused", args)
		}
	}
	found := false
	for _, v := range AllVerbNames() {
		found = found || v == VerbGrubPasswordInstall
	}
	if !found {
		t.Fatal("grub-password-install missing from AllVerbNames")
	}
}

// W1-D review P3-3: staging paths with ".." (or not clean) are refused for every staging verb.
func TestStagingPathsRefuseDotDot(t *testing.T) {
	for _, verb := range []string{VerbGrubPasswordInstall, VerbConsolePasswordInstall, VerbStackDotenvInstall} {
		for _, p := range []string{"/run/amastan/../../etc/hostname", "/run/amastan/a/../b", "/run/amastan/./x", "/run/amastan//x", "/tmp/amastan-test/../x"} {
			if Parse(verb, []string{p}) == nil {
				t.Fatalf("%s %q must be refused", verb, p)
			}
		}
		if err := Parse(verb, []string{"/run/amastan/x.staging"}); err != nil {
			t.Fatalf("%s clean path: %v", verb, err)
		}
	}
}
