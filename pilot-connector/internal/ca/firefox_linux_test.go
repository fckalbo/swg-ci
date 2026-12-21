//go:build linux

package ca

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// W7-LINUX L3 item 2: Firefox (deb and snap) trusts the agent's CAs through its enterprise policy.
// The policy file is shared with the network area (Proxy, DNSOverHTTPS) and possibly the customer:
// only the agent's keys change.

const ffPolicies = "/etc/firefox/policies/policies.json"

func readDoc(t *testing.T, f *fakeLinux, real string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(f.read(real)), &doc); err != nil {
		t.Fatalf("%s: %v", real, err)
	}
	return doc
}

func certificatesOf(doc map[string]any) map[string]any {
	pol, _ := doc["policies"].(map[string]any)
	c, _ := pol["Certificates"].(map[string]any)
	return c
}

func TestLinuxFirefoxDebAndSnapShareOnePolicyAndESRHasItsOwn(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (deb)")
	f.installFirefox("firefox (snap)")
	f.installFirefox("firefox-esr (deb)")
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ffPolicies, "/etc/firefox-esr/policies/policies.json"} {
		certs := certificatesOf(readDoc(t, f, p))
		list, _ := certs["Install"].([]any)
		want := strings.TrimSuffix(p, "policies.json") + caFileName(ca.sum)
		if len(list) != 1 || list[0] != want {
			t.Fatalf("%s Certificates.Install = %v, want [%s] (next to the policy, readable by the snap)", p, list, want)
		}
		if certs["ImportEnterpriseRoots"] != true {
			t.Fatalf("%s: ImportEnterpriseRoots not set: %v", p, certs)
		}
		if f.read(want) != string(ca.pem) {
			t.Fatalf("%s does not hold the CA", want)
		}
	}
	if ok, detail := VerifyTrusted(ca.path); !ok || !strings.Contains(detail, "Firefox policy") {
		t.Fatalf("every target holds it: ok=%v %q", ok, detail)
	}
}

func TestLinuxFirefoxNotInstalledGetsNoPolicy(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f.path("/etc/firefox")); !os.IsNotExist(err) {
		t.Fatal("no Firefox here: nothing may be written under /etc/firefox")
	}
}

// The network area's keys, a customer's own CA entry, odd numbers and a customer's explicit
// ImportEnterpriseRoots=false all survive; removal takes out only the agent's entry.
func TestLinuxFirefoxPolicyKeepsWhatIsNotTheAgents(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (snap)")
	f.mkfile(ffPolicies, `{
  "policies": {
    "Proxy": {"Mode": "manual", "HTTPProxy": "proxy.example.test:80", "Locked": true},
    "DNSOverHTTPS": {"Enabled": false, "Locked": true},
    "Certificates": {"ImportEnterpriseRoots": false, "Install": ["/etc/firefox/policies/customer.crt"]},
    "DownloadDirectory": "/srv/x",
    "SomeNumber": 12345678901234567890
  },
  "comment": "the customer's"
}`)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	doc := readDoc(t, f, ffPolicies)
	pol := doc["policies"].(map[string]any)
	certs := certificatesOf(doc)
	if certs["ImportEnterpriseRoots"] != false {
		t.Fatalf("a value someone set was flipped: %v", certs["ImportEnterpriseRoots"])
	}
	list := certs["Install"].([]any)
	if len(list) != 2 || list[0] != "/etc/firefox/policies/customer.crt" {
		t.Fatalf("Install = %v: the customer's entry must stay first, the agent's added", list)
	}
	if pol["Proxy"] == nil || pol["DNSOverHTTPS"] == nil || pol["DownloadDirectory"] != "/srv/x" || doc["comment"] != "the customer's" {
		t.Fatalf("other keys lost: %v", doc)
	}
	if !strings.Contains(f.read(ffPolicies), "12345678901234567890") {
		t.Fatal("a number was rewritten")
	}

	if err := Uninstall(ca.pem); err != nil {
		t.Fatal(err)
	}
	certs = certificatesOf(readDoc(t, f, ffPolicies))
	if list := certs["Install"].([]any); len(list) != 1 || list[0] != "/etc/firefox/policies/customer.crt" {
		t.Fatalf("after uninstall Install = %v: only the agent's entry may go", list)
	}
}

func TestLinuxFirefoxPolicyThatIsNotJSONIsLeftAlone(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (deb)")
	f.mkfile(ffPolicies, "{ this is not json")
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	err := Install(ca.path, true)
	if err == nil || !strings.Contains(err.Error(), "not a JSON object") {
		t.Fatalf("an unreadable policy must fail the install and say so, got %v", err)
	}
	if f.read(ffPolicies) != "{ this is not json" {
		t.Fatal("a policy the agent cannot read was overwritten")
	}
	if ok, _ := VerifyTrusted(ca.path); ok {
		t.Fatal("Firefox does not have it: ca_ok must be false")
	}
	if !f.bundleHolds(ca.der) {
		t.Fatal("the system store part must still be done")
	}
}

// Purge: ImportEnterpriseRoots only if the agent added it; the file and folders only if the agent
// created them and nothing else is in them.
func TestLinuxFirefoxPurgeUndoesOnlyTheAgentsKeys(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (snap)")
	f.installFirefox("firefox-esr (deb)")
	f.mkfile("/etc/firefox-esr/policies/policies.json", `{"policies":{"Proxy":{"Mode":"none"}}}`)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	res := PurgeTrust(context.Background())
	if len(res.Failed) != 0 {
		t.Fatalf("purge failed: %+v", res)
	}
	if _, err := os.Stat(f.path("/etc/firefox")); !os.IsNotExist(err) {
		t.Fatalf("/etc/firefox was created by the agent and is empty again: must be gone (%v) %+v", err, res)
	}
	doc := readDoc(t, f, "/etc/firefox-esr/policies/policies.json")
	pol := doc["policies"].(map[string]any)
	if _, ok := pol["Certificates"]; ok || pol["Proxy"] == nil {
		t.Fatalf("ESR policy after purge: %v (the agent's Certificates go, the rest stays)", doc)
	}
	if !containsSub(res.Left, "/etc/firefox-esr/policies/policies.json") {
		t.Fatalf("the kept policy must be listed under Left: %+v", res)
	}
}

// networkArea plays L2's writer (feat/w7-linux-network, linuxpolicy): it merges its own keys,
// Proxy and DNSOverHTTPS, into policies.json by key and keeps every other key, Certificates included.
func networkArea(t *testing.T, f *fakeLinux, gateway string) map[string]any {
	t.Helper()
	ours := map[string]any{
		"Proxy": map[string]any{"Mode": "manual", "Locked": true, "HTTPProxy": gateway,
			"UseHTTPProxyForAllProtocols": true, "Passthrough": "localhost, 127.0.0.1"},
		"DNSOverHTTPS": map[string]any{"Enabled": false, "Locked": true},
	}
	doc := map[string]any{}
	if raw, err := os.ReadFile(f.path(ffPolicies)); err == nil {
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
	}
	pol, _ := doc["policies"].(map[string]any)
	if pol == nil {
		pol = map[string]any{}
		doc["policies"] = pol
	}
	for k, v := range ours {
		pol[k] = v
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	f.mkfile(ffPolicies, string(raw))
	return ours
}

// The CTO's merge rule: the network area's keys survive every trust write and removal, in any
// order of ticks, and a file the agent created stays while the network area still uses it.
func TestLinuxFirefoxPolicySharedWithTheNetworkArea(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (snap)")
	theirs := func(step string, want map[string]any) {
		t.Helper()
		pol := readDoc(t, f, ffPolicies)["policies"].(map[string]any)
		for k, v := range want {
			if !reflect.DeepEqual(pol[k], v) {
				t.Fatalf("%s: the network area's %s is %v, want %v", step, k, pol[k], v)
			}
		}
	}
	installs := func(step string, n int) {
		t.Helper()
		list, _ := certificatesOf(readDoc(t, f, ffPolicies))["Install"].([]any)
		if len(list) != n {
			t.Fatalf("%s: Certificates.Install = %v, want %d entries", step, list, n)
		}
	}

	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil { // the agent creates policies.json
		t.Fatal(err)
	}
	want := networkArea(t, f, "gw.example.test:80") // then the network area's tick
	inter := newTestCA(t, InterceptionCACN, "interception-ca.crt")
	for _, c := range []testCA{ca, inter, ca} { // trust ticks, one CA already there
		if err := Install(c.path, true); err != nil {
			t.Fatal(err)
		}
	}
	theirs("after the trust writes", want)
	installs("after the trust writes", 2)

	want = networkArea(t, f, "gw2.example.test:8080") // the gateway moved
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	theirs("a trust tick after the gateway moved", want)
	if ok, detail := VerifyTrusted(inter.path); !ok {
		t.Fatalf("the network area's write must not cost the agent's CA: %s", detail)
	}

	if err := Uninstall(inter.pem); err != nil {
		t.Fatal(err)
	}
	theirs("after uninstall", want)
	installs("after uninstall", 1)

	res := PurgeTrust(context.Background())
	if len(res.Failed) != 0 {
		t.Fatalf("purge failed: %+v", res)
	}
	if _, err := os.Stat(f.path(ffPolicies)); err != nil {
		t.Fatalf("the agent created policies.json but the network area still uses it: must stay (%v)", err)
	}
	theirs("after purge", want)
	if _, ok := readDoc(t, f, ffPolicies)["policies"].(map[string]any)["Certificates"]; ok {
		t.Fatal("after purge the agent's Certificates must be gone")
	}
	if !containsSub(res.Left, ffPolicies) {
		t.Fatalf("the kept policy must be listed under Left: %+v", res)
	}
}
