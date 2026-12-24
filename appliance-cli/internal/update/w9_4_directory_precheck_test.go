package update_test

// W9-4 (ruling W9-4 LDAP SOURCE): once Keycloak leaves by the management egress bridge, its LDAP
// traffic comes from SWG_MGMT_IP. The upgrade pre-check runs the directory probe from that path
// before the switch and warns by name. It is a warning, never a refusal: the operator may still
// update, and the Directory health row turns red with the same reason afterwards.
// Failing first on 1b04b56e: Deps.DirectoryFromMgmt, DirectoryProbe and PreCheckWarnings do not exist.

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func w94Manifest() *update.Manifest { return &update.Manifest{Edition: "lite", SizeBytes: 1} }

func w94Probe(p update.DirectoryProbe, err error) func() (update.DirectoryProbe, error) {
	return func() (update.DirectoryProbe, error) { return p, err }
}

func w94Find(ws []update.Warning, key string) (update.Warning, bool) {
	for _, w := range ws {
		if w.Key == key {
			return w, true
		}
	}
	return update.Warning{}, false
}

func TestPreCheckWarnsByNameWhenDirectoryNotReachableFromMgmt(t *testing.T) {
	deps := baseDeps(t)
	deps.DirectoryFromMgmt = w94Probe(update.DirectoryProbe{
		Applicable: true,
		Reachable:  false,
		MgmtIP:     "192.0.2.10",
		Unreached:  []string{"dc01.corp.example:636", "dc02.corp.example:389"},
	}, nil)
	m := w94Manifest()
	if err := update.SharedPreCheck(m, deps); err != nil {
		t.Fatalf("a directory warning must not refuse the update: %v", err)
	}
	w, ok := w94Find(update.PreCheckWarnings(m, deps), "update.warnDirectoryFromMgmt")
	if !ok {
		t.Fatalf("no named directory warning: %+v", update.PreCheckWarnings(m, deps))
	}
	for _, want := range []string{"192.0.2.10", "dc01.corp.example:636", "dc02.corp.example:389", "firewall", "company sign-in"} {
		if !strings.Contains(w.Msg, want) {
			t.Fatalf("warning %q must name %q", w.Msg, want)
		}
	}
}

func TestPreCheckNoDirectoryWarningWhenReachableOrNotUsed(t *testing.T) {
	for name, p := range map[string]update.DirectoryProbe{
		"reachable":      {Applicable: true, Reachable: true, MgmtIP: "192.0.2.10"},
		"one dc answers": {Applicable: true, Reachable: true, MgmtIP: "192.0.2.10", Unreached: []string{"dc01.corp.example:636"}},
		"sso off":        {Applicable: false},
	} {
		deps := baseDeps(t)
		deps.DirectoryFromMgmt = w94Probe(p, nil)
		ws := update.PreCheckWarnings(w94Manifest(), deps)
		if _, ok := w94Find(ws, "update.warnDirectoryFromMgmt"); ok {
			t.Fatalf("%s: unexpected warning %+v", name, ws)
		}
		if _, ok := w94Find(ws, "update.warnDirectoryUnchecked"); ok {
			t.Fatalf("%s: unexpected unchecked warning %+v", name, ws)
		}
	}
}

func TestPreCheckSaysPlainlyWhenTheDirectoryCouldNotBeChecked(t *testing.T) {
	for name, probe := range map[string]func() (update.DirectoryProbe, error){
		"not configured": nil,
		"probe failed":   w94Probe(update.DirectoryProbe{}, errors.New("exit status 1: compose run keycloak-init")),
	} {
		deps := baseDeps(t)
		deps.DirectoryFromMgmt = probe
		m := w94Manifest()
		if err := update.SharedPreCheck(m, deps); err != nil {
			t.Fatalf("%s: must warn, not refuse: %v", name, err)
		}
		w, ok := w94Find(update.PreCheckWarnings(m, deps), "update.warnDirectoryUnchecked")
		if !ok {
			t.Fatalf("%s: a check that cannot run must say so (never silent)", name)
		}
		if !strings.Contains(w.Msg, "management address") || strings.Contains(w.Msg, "exit status") {
			t.Fatalf("%s: plain message expected, got %q", name, w.Msg)
		}
	}
}
