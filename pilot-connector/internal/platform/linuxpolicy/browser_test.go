//go:build linux

package linuxpolicy_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 item 2 (row 21): DoH off sits in the same browser policy files as the proxy lock, for
// Chrome, Chromium and Firefox, deb and snap. The keys are the ones sidecar
// browser_catalog/policy.py sends (registry-shaped, as JSON decodes them: numbers are float64); the
// Linux agent translates that shape, so the sidecar needs no Linux shape.

func sidecarCatalog() domain.BrowserPolicy {
	return domain.BrowserPolicy{
		Edge:    map[string]any{"ProxySettings": float64(1), "DnsOverHttpsMode": "off"},
		Chrome:  map[string]any{"DnsOverHttpsMode": "off"},
		Firefox: map[string]any{"DnsOverHttpsMode": "off", "DNSOverHTTPS": `{"Enabled":false,"Locked":true}`},
		Brave:   map[string]any{"DnsOverHttpsMode": "off"},
	}
}

const (
	pChromium     = "/etc/chromium/policies/managed/amastan.json"
	pChromiumSnap = "/etc/chromium-browser/policies/managed/amastan.json"
	pChromiumData = "/var/snap/chromium/current/policies/managed/amastan.json"
	pBrave        = "/etc/brave/policies/managed/amastan.json"
	pEdge         = "/etc/opt/edge/policies/managed/amastan.json"
	pFirefoxESR   = "/etc/firefox-esr/policies/policies.json"
)

// installed marks browsers as installed on the fake root: Debian chromium and firefox-esr debs,
// the Chromium snap (with its data folder through the "current" link), Brave and Edge.
func installed(t *testing.T, root string) {
	t.Helper()
	for _, d := range []string{"usr/lib/chromium", "usr/lib/firefox-esr", "snap/chromium/2847",
		"var/snap/chromium/2847", "opt/brave.com/brave", "opt/microsoft/msedge"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("2847", filepath.Join(root, "var/snap/chromium/current")); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserDoHOffSitsNextToTheProxyLock(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
		t.Fatal(err)
	}
	chrome := readJSON(t, h.Root, pChrome)
	if chrome["DnsOverHttpsMode"] != "off" || chrome["ProxySettings"] == nil {
		t.Errorf("Chrome: DoH off and the proxy lock in one file, got %#v", chrome)
	}
	fx := firefoxPolicies(t, h.Root, pFirefox)
	want := map[string]any{"Enabled": false, "Locked": true}
	if !reflect.DeepEqual(fx["DNSOverHTTPS"], want) {
		t.Errorf("Firefox DNSOverHTTPS must be the policy object %v, got %#v", want, fx["DNSOverHTTPS"])
	}
	if _, ok := fx["DnsOverHttpsMode"]; ok {
		t.Error("DnsOverHttpsMode is a Chromium policy: Firefox would list it as an error")
	}
	if fx["Proxy"] == nil {
		t.Error("Firefox: the proxy lock must stay next to DoH off")
	}
	if ok, why := h.BrowserInPlace(ctx); !ok {
		t.Fatalf("browser policy must read back in place: %v", why)
	}
	inPlace(t, h)
}

func TestBrowserEveryInstalledBrowserDebAndSnap(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	installed(t, h.Root)
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pChrome, pChromium, pChromiumSnap, pChromiumData, pBrave, pEdge} {
		doc := readJSON(t, h.Root, p)
		if doc["DnsOverHttpsMode"] != "off" {
			t.Errorf("%s: DnsOverHttpsMode = %v", p, doc["DnsOverHttpsMode"])
		}
		ps, ok := doc["ProxySettings"].(map[string]any)
		if !ok || ps["ProxyServer"] != "192.0.2.79:80" {
			t.Errorf("%s: ProxySettings must be the proxy object from the network policy, got %#v", p, doc["ProxySettings"])
		}
	}
	for _, p := range []string{pFirefox, pFirefoxESR} {
		fx := firefoxPolicies(t, h.Root, p)
		if fx["DNSOverHTTPS"] == nil || fx["Proxy"] == nil {
			t.Errorf("%s: want DNSOverHTTPS and Proxy, got %#v", p, fx)
		}
	}
	// The snap data file is reached through the "current" link, so a snap refresh carries it.
	if lt.ReadFile(t, h.Root, "/var/snap/chromium/2847/policies/managed/amastan.json") == "" {
		t.Error("the Chromium snap policy must be in the snap's data folder")
	}
	if ok, why := h.BrowserInPlace(ctx); !ok {
		t.Fatalf("browser policy must read back in place: %v", why)
	}
	inPlace(t, h)
}

func TestBrowserTargetsNotInstalledAreNotCreated(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"/etc/chromium", "/etc/chromium-browser", "/var/snap", "/etc/brave", "/etc/opt/edge", "/etc/firefox-esr"} {
		if _, err := os.Lstat(filepath.Join(h.Root, d)); err == nil {
			t.Errorf("%s created although that browser is not installed", d)
		}
	}
	// Chrome (deb) and Firefox (deb, snap and the Mozilla tarball read /etc/firefox) are always
	// covered, like the Windows HKLM policy, so a later install starts managed.
	for _, p := range []string{pChrome, pFirefox} {
		if lt.ReadFile(t, h.Root, p) == "" {
			t.Errorf("%s must be written", p)
		}
	}
}

func TestBrowserDriftIsSeenAndOneApplyRepairsIt(t *testing.T) {
	for name, mutate := range map[string]func(t *testing.T, root string){
		"chrome file removed": func(t *testing.T, root string) { _ = os.Remove(filepath.Join(root, pChrome)) },
		"firefox DoH turned on": func(t *testing.T, root string) {
			lt.WriteFile(t, root, pFirefox, strings.Replace(lt.ReadFile(t, root, pFirefox), `"Enabled": false`, `"Enabled": true`, 1))
		},
		"a browser installed after the apply": func(t *testing.T, root string) {
			_ = os.MkdirAll(filepath.Join(root, "usr/lib/chromium"), 0o755)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := lt.New(t)
			desktop(t, h.Root)
			if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
				t.Fatal(err)
			}
			mutate(t, h.Root)
			if ok, _ := h.BrowserInPlace(ctx); ok {
				t.Fatal("drift must be seen")
			}
			if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
				t.Fatal(err)
			}
			if ok, why := h.BrowserInPlace(ctx); !ok {
				t.Fatalf("one apply must repair it: %v", why)
			}
		})
	}
}

func TestBrowserNeverAppliedIsNotInPlace(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	if ok, _ := h.BrowserInPlace(ctx); ok {
		t.Fatal("nothing written: browser policy is not in place")
	}
}

func TestBrowserForeignFirefoxPolicyFileIsMergedNotReplaced(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	lt.WriteFile(t, h.Root, pFirefox, `{"policies": {"Certificates": {"ImportEnterpriseRoots": true}, "DisableTelemetry": true}}`)
	if err := h.ApplyBrowser(ctx, sidecarCatalog()); err != nil {
		t.Fatal(err)
	}
	fx := firefoxPolicies(t, h.Root, pFirefox)
	if fx["DisableTelemetry"] != true || fx["Certificates"] == nil || fx["DNSOverHTTPS"] == nil {
		t.Errorf("merge must keep the foreign policies and add ours: %#v", fx)
	}

	// A broken foreign file is never overwritten: the apply fails and says so.
	h2, _ := lt.New(t)
	desktop(t, h2.Root)
	lt.WriteFile(t, h2.Root, pFirefox, `{"policies": {`)
	err := h2.ApplyBrowser(ctx, sidecarCatalog())
	if err == nil || !strings.Contains(err.Error(), "policies.json") {
		t.Fatalf("want an error naming the unreadable policies.json, got %v", err)
	}
	if got := lt.ReadFile(t, h2.Root, pFirefox); got != `{"policies": {` {
		t.Errorf("the foreign file must be left as it was, got %q", got)
	}
}
