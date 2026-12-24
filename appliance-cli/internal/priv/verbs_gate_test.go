package priv

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestSSHGateVerbListMatchesPriv(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	gate := filepath.Join(repoRoot, "packaging", "host", "bin", "amastan-ssh-gate")
	body, err := os.ReadFile(gate)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?s)AMASTAN_PRIV_VERBS=\((.*?)\)`)
	m := re.FindSubmatch(body)
	if len(m) != 2 {
		t.Fatal("AMASTAN_PRIV_VERBS block not found")
	}
	var fromGate []string
	word := regexp.MustCompile(`^[a-z0-9-]+$`)
	for _, line := range strings.Split(string(m[1]), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if word.MatchString(line) {
			fromGate = append(fromGate, line)
		}
	}
	// Console/support-only verbs: reached as root by the appliance console or the break-glass
	// support menu, never through the amastan SSH gate.
	// host-firewall-apply, grub-password-install: only Setup on tty1 runs them (W1-D).
	// change-*-address: support menu only (F-110 / W3-N).
	// stack-dotenv-merge-missing: stack prepare only, as root (W3-K); never over SSH.
	consoleOnly := map[string]bool{
		VerbStackRestart: true, VerbHostFirewallApply: true, VerbGrubPasswordInstall: true,
		VerbChangeMgmtAddress: true, VerbChangeDataAddress: true, VerbStackDotenvMergeMissing: true,
		// W4-HW-d: grow-root / data-disk-enrol are console or Health→host-agent only.
		VerbGrowRoot: true, VerbDataDiskEnrol: true,
		VerbUpdateStage: true, VerbUpdateApply: true, VerbUpdateRollback: true, VerbUpdateBootRecover: true,
		// W9-2: host agent / Go agent only.
		VerbMetricsPush: true,
		// W9-6: Go agent only ("Use my monitoring").
		VerbOwnMonitoring: true,
		// W9-4: the broker apply and Test run only from the host agent (console), never over SSH.
		VerbKeycloakBrokerApply: true, VerbKeycloakBrokerTest: true,
	}
	var want []string
	for _, v := range AllVerbNames() {
		if !consoleOnly[v] {
			want = append(want, v)
		}
	}
	for _, v := range fromGate {
		if consoleOnly[v] {
			t.Fatalf("ssh-gate allows the console-only verb %s", v)
		}
	}
	sort.Strings(fromGate)
	sort.Strings(want)
	if strings.Join(fromGate, ",") != strings.Join(want, ",") {
		t.Fatalf("ssh-gate verbs:\n%v\npriv verbs:\n%v", fromGate, want)
	}
}

// Every Verb* constant Parse accepts is in AllVerbNames, so the parity tests above cannot miss a
// verb (W3-K added stack-dotenv-merge-missing to Parse but not to the list; CTO 2026-12-14).
func TestAllVerbNamesListsStackDotenvMergeMissing(t *testing.T) {
	for _, v := range AllVerbNames() {
		if v == VerbStackDotenvMergeMissing {
			return
		}
	}
	t.Fatal("stack-dotenv-merge-missing missing from AllVerbNames")
}
