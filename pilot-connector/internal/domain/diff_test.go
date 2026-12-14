package domain

import "testing"

func TestComputeDiffProxyDrift(t *testing.T) {
	desired := DesiredState{
		Version: 3,
		Network: NetworkPolicy{ProxyMode: "pac", PACURL: "file:///C:/proxy.pac"},
	}
	observed := ObservedState{ProxyMode: "direct", PACURL: "", AppliedVersion: 2}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionApplyProxy {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ApplyProxy, got %#v", diff.Actions)
	}
	if len(diff.Drift) == 0 || diff.Drift[0] != "proxy_drift" {
		t.Fatalf("expected proxy_drift, got %v", diff.Drift)
	}
}

func TestComputeDiffNoopWhenMatched(t *testing.T) {
	desired := DesiredState{
		Version: 1,
		Network: NetworkPolicy{ProxyMode: "pac", PACURL: "file:///x"},
		DNS:     DNSPolicy{Mode: "none"},
	}
	observed := ObservedState{
		ProxyMode:      "pac",
		PACURL:         "file:///x",
		CATrusted:      true,
		BrowserOK:      true,
		AppliedVersion: 1,
	}
	diff := ComputeDiff(desired, observed)
	if len(diff.Actions) != 1 || diff.Actions[0].Type != ActionNoop {
		t.Fatalf("expected Noop, got %#v", diff.Actions)
	}
}

func TestComputeDiffInstallsMissingBrowser(t *testing.T) {
	desired := DesiredState{
		Version: 1,
		Software: SoftwarePolicy{Browsers: []SoftwareBrowser{{
			ID: "chrome", Version: "fetched-1", SHA256: "abc", URL: "/pilot/packages/chrome/fetched-1",
		}}},
	}
	observed := ObservedState{AppliedVersion: 1, BrowserOK: true, CATrusted: true}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionInstallSoftware && a.Meta["id"] == "chrome" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected InstallSoftware chrome, got %#v", diff.Actions)
	}
}

func TestComputeDiffSkipsInstalledBrowser(t *testing.T) {
	desired := DesiredState{
		Version: 1,
		Software: SoftwarePolicy{Browsers: []SoftwareBrowser{{
			ID: "chrome", Version: "fetched-1", SHA256: "abc", URL: "/pilot/packages/chrome/fetched-1",
		}}},
	}
	observed := ObservedState{
		AppliedVersion:    1,
		BrowserOK:         true,
		CATrusted:         true,
		InstalledBrowsers: []InstalledBrowser{{ID: "chrome", Version: "131.0"}},
	}
	diff := ComputeDiff(desired, observed)
	for _, a := range diff.Actions {
		if a.Type == ActionInstallSoftware {
			t.Fatalf("did not expect InstallSoftware, got %#v", diff.Actions)
		}
	}
}

func TestComputeDiffAvailableDoesNotInstall(t *testing.T) {
	desired := DesiredState{
		Version: 1,
		Software: SoftwarePolicy{Available: []SoftwareBrowser{{
			ID: "chrome", Version: "v1", SHA256: "abc", URL: "/pilot/packages/chrome/v1",
		}}},
	}
	observed := ObservedState{AppliedVersion: 1, BrowserOK: true, CATrusted: true}
	diff := ComputeDiff(desired, observed)
	for _, a := range diff.Actions {
		if a.Type == ActionInstallSoftware {
			t.Fatalf("available catalog must not install, got %#v", diff.Actions)
		}
	}
}

func TestComputeDiffDirectStripsPAC(t *testing.T) {
	desired := DesiredState{
		Version: 4,
		Network: NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.168.122.79", HTTPPort: 80},
	}
	observed := ObservedState{ProxyMode: "pac", PACURL: "file:///C:/ProgramData/AI-SWG/pilot/proxy.pac", AppliedVersion: 3}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionApplyProxy {
			found = true
		}
	}
	if !found {
		t.Fatalf("direct must apply to strip PAC, got %#v", diff.Actions)
	}
	if len(diff.Drift) == 0 || diff.Drift[0] != "proxy_drift" {
		t.Fatalf("expected proxy_drift, got %v", diff.Drift)
	}
}

func TestComputeDiffDirectVsSystemIsDrift(t *testing.T) {
	desired := DesiredState{Version: 1, Network: NetworkPolicy{ProxyMode: "direct"}}
	observed := ObservedState{ProxyMode: "system", PACURL: ""}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionApplyProxy {
			found = true
		}
	}
	if !found {
		t.Fatalf("system (legacy label) must not match desired direct, got %#v", diff.Actions)
	}
}

func TestComputeDiffDNSNoneClearsLeftoverWithoutDrift(t *testing.T) {
	desired := DesiredState{Version: 1, Network: NetworkPolicy{ProxyMode: "direct"}, DNS: DNSPolicy{Mode: "none"}}
	observed := ObservedState{ProxyMode: "direct", DNSMode: "nrpt", BrowserOK: true, CATrusted: true}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionApplyDNS {
			found = true
		}
	}
	if !found {
		t.Fatalf("desired none must apply to clear leftover NRPT, got %#v", diff.Actions)
	}
	for _, d := range diff.Drift {
		if d == "dns_drift" {
			t.Fatalf("none vs leftover must not set dns_drift: %v", diff.Drift)
		}
	}
}

func TestComputeDiffDirectMatched(t *testing.T) {
	desired := DesiredState{Version: 1, Network: NetworkPolicy{ProxyMode: "direct"}}
	observed := ObservedState{ProxyMode: "direct", PACURL: "", AppliedVersion: 1, BrowserOK: true, CATrusted: true}
	diff := ComputeDiff(desired, observed)
	if len(diff.Actions) != 1 || diff.Actions[0].Type != ActionNoop {
		t.Fatalf("expected Noop, got %#v", diff.Actions)
	}
}

func TestComputeDiffFirewallEnable(t *testing.T) {
	desired := DesiredState{
		Version:  1,
		Network:  NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.168.122.79", HTTPPort: 80, HTTPSPort: 443},
		Firewall: FirewallPolicy{Enabled: true},
	}
	observed := ObservedState{ProxyMode: "direct", AppliedVersion: 1, BrowserOK: true, CATrusted: true}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionApplyFirewall {
			found = true
			if a.Meta["enabled"] != "1" || a.Meta["fp"] == "" {
				t.Fatalf("expected enabled firewall action with fp, got %#v", a)
			}
		}
	}
	if !found {
		t.Fatalf("expected ApplyFirewall, got %#v", diff.Actions)
	}
}

func TestComputeDiffFirewallMatchedNoop(t *testing.T) {
	desired := DesiredState{
		Version:  1,
		Network:  NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.168.122.79", HTTPPort: 80, HTTPSPort: 443},
		Firewall: FirewallPolicy{Enabled: true},
	}
	fp := FirewallFingerprint(desired)
	observed := ObservedState{
		ProxyMode: "direct", AppliedVersion: 1, BrowserOK: true, CATrusted: true,
		FirewallFingerprint: fp,
	}
	diff := ComputeDiff(desired, observed)
	for _, a := range diff.Actions {
		if a.Type == ActionApplyFirewall {
			t.Fatalf("matched firewall must not re-apply: %#v", diff.Actions)
		}
	}
}

func TestComputeDiffFirewallClearLeftover(t *testing.T) {
	desired := DesiredState{Version: 1, Network: NetworkPolicy{ProxyMode: "direct"}, Firewall: FirewallPolicy{Enabled: false}}
	observed := ObservedState{
		ProxyMode: "direct", AppliedVersion: 1, BrowserOK: true, CATrusted: true,
		FirewallFingerprint: "deadbeef",
	}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionApplyFirewall && a.Meta["enabled"] == "0" {
			found = true
		}
	}
	if !found {
		t.Fatalf("disabled with leftover fp must clear, got %#v", diff.Actions)
	}
}

func TestComputeDiffFlushDLP(t *testing.T) {
	desired := DesiredState{Version: 1, DLP: DLPPolicy{Visibility: true}}
	observed := ObservedState{DLPSpoolDepth: 4, AppliedVersion: 1, BrowserOK: true, CATrusted: true}
	diff := ComputeDiff(desired, observed)
	found := false
	for _, a := range diff.Actions {
		if a.Type == ActionFlushDLP {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected FlushDLP, got %#v", diff.Actions)
	}
}
