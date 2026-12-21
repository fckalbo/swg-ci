//go:build linux

package linuxpolicy_test

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 item 6: every file, line, key, folder and table the network area adds is in its
// ledger, so the uninstall (L1's apt remove / purge) takes away exactly that, puts back a foreign
// value it replaced, and lists the foreign settings it kept (the W6-F lesson).

// foreignDesktop is a desktop an admin already configured: settings the agent must keep.
func foreignDesktop(t *testing.T, h *linuxpolicy.Host, r *lt.Runner) {
	t.Helper()
	desktop(t, h.Root)
	lt.WriteFile(t, h.Root, pEnv, foreignEnv+`http_proxy="http://203.0.113.9:3128"`+"\nLANG=fr_FR.UTF-8")
	lt.WriteFile(t, h.Root, pProfile, "user-db:user\nsystem-db:local\n")
	lt.WriteFile(t, h.Root, "/etc/dconf/db/local.d/00-site", "[org/gnome/desktop/screensaver]\nlock-enabled=true\n")
	lt.WriteFile(t, h.Root, pFirefox, "{\n  \"policies\": {\n    \"Certificates\": {\"ImportEnterpriseRoots\": true},\n    \"Proxy\": {\"Mode\": \"system\"}\n  }\n}\n")
	lt.WriteFile(t, h.Root, "/etc/opt/chrome/policies/managed/site.json", `{"HomepageLocation": "https://intranet.example"}`)
	// The admin's own dconf database was compiled before the agent came.
	if _, err := r.Run(ctx, nil, "dconf", "update"); err != nil {
		t.Fatal(err)
	}
	r.Calls = nil
}

func TestUninstallRemovesExactlyWhatTheAgentAdded(t *testing.T) {
	h, r := lt.New(t)
	foreignDesktop(t, h, r)
	installed(t, h.Root)
	before := lt.Snapshot(t, h.Root)

	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	if err := h.RecordDNSIntent(ctx, domain.DNSPolicy{Mode: "nrpt"}); err != nil {
		t.Fatal(err)
	}
	entries, err := h.Entries()
	if err != nil || len(entries) == 0 {
		t.Fatalf("the ledger must list what was added: %v %v", entries, err)
	}

	rem, err := h.Uninstall(ctx)
	if err != nil {
		t.Fatal(err)
	}
	after := lt.Snapshot(t, h.Root)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("after uninstall the PC must be as before the agent:\n%s", diff(before, after))
	}
	if r.Table() != "" {
		t.Error("the nftables table must be gone")
	}
	removed := strings.Join(rem.Removed, "\n")
	mustContain(t, "Removed", removed, "inet amastan_agent", pApt, pEnv, pKeyfile, pChrome, pChromiumData, pFirefox)
	left := strings.Join(rem.Left, "\n")
	mustContain(t, "Left", left, "http_proxy", "system-db:local", "Certificates", "site.json")
	if e, _ := h.Entries(); len(e) != 0 {
		t.Errorf("the ledger must be empty after uninstall, got %v", e)
	}

	// A second run finds nothing left to remove and does not fail.
	rem2, err := h.Uninstall(ctx)
	if err != nil || len(rem2.Removed) != 0 {
		t.Fatalf("second uninstall: removed=%v err=%v", rem2.Removed, err)
	}
}

func TestUninstallPutsBackTheForeignValueTheAgentReplaced(t *testing.T) {
	h, r := lt.New(t)
	foreignDesktop(t, h, r)
	original := lt.ReadFile(t, h.Root, pFirefox)
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	fx, _ := firefoxPolicies(t, h.Root, pFirefox)["Proxy"].(map[string]any)
	if fx["Mode"] != "manual" {
		t.Fatalf("the agent's proxy must be in force while installed: %#v", fx)
	}
	if _, err := h.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if got := lt.ReadFile(t, h.Root, pFirefox); got != original {
		t.Fatalf("the foreign policies.json must come back as it was:\n%s\nwant:\n%s", got, original)
	}
}

// Another component (L3 trust, or the admin) changed the shared Firefox file while the agent was
// installed: the uninstall takes out only the agent's keys and keeps the newer foreign ones.
func TestUninstallKeepsForeignChangesMadeAfterInstall(t *testing.T) {
	h, r := lt.New(t)
	foreignDesktop(t, h, r)
	if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
		t.Fatal(err)
	}
	doc := lt.ReadFile(t, h.Root, pFirefox)
	lt.WriteFile(t, h.Root, pFirefox, strings.Replace(doc, `"policies": {`, `"policies": {"DisableTelemetry": true,`, 1))
	if _, err := h.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	fx := firefoxPolicies(t, h.Root, pFirefox)
	if fx["DisableTelemetry"] != true || fx["Certificates"] == nil {
		t.Errorf("foreign policies must stay: %#v", fx)
	}
	if _, ok := fx["DNSOverHTTPS"]; ok {
		t.Error("the agent's DNSOverHTTPS must be gone")
	}
}

func diff(a, b map[string]string) string {
	var out []string
	for k, v := range a {
		if w, ok := b[k]; !ok {
			out = append(out, "missing after: "+k)
		} else if v != w {
			out = append(out, "changed: "+k+"\n--- before\n"+v+"\n--- after\n"+w)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, "added: "+k)
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}
