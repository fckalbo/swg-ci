package domain

import (
	"fmt"
	"strings"
)

// ComputeDiff returns reconcile actions for desired vs observed (pure, unit-tested).
func ComputeDiff(desired DesiredState, observed ObservedState) Diff {
	var d Diff
	seq := 0
	nextID := func(t ActionType) string {
		seq++
		return fmt.Sprintf("%s-%d-v%d", t, seq, desired.Version)
	}

	wantProxy := strings.ToLower(strings.TrimSpace(desired.Network.ProxyMode))
	if wantProxy == "" {
		wantProxy = "none"
	}
	obsMode := strings.ToLower(strings.TrimSpace(observed.ProxyMode))
	obsPAC := strings.TrimSpace(observed.PACURL)
	wantPAC := strings.TrimSpace(desired.Network.PACURL)
	proxyDrift := false
	switch wantProxy {
	case "none":
		// no proxy obligation
	case "direct":
		if obsMode != "direct" || obsPAC != "" {
			proxyDrift = true
		}
	default:
		if obsMode != wantProxy || (wantPAC != "" && obsPAC != wantPAC) {
			proxyDrift = true
		}
	}
	if proxyDrift {
		d.Drift = append(d.Drift, "proxy_drift")
		d.Actions = append(d.Actions, Action{
			ID:   nextID(ActionApplyProxy),
			Type: ActionApplyProxy,
			Meta: map[string]string{"mode": wantProxy, "pac_url": wantPAC},
		})
	}

	if fp := strings.TrimSpace(desired.Trust.CAFingerprint); fp != "" || strings.TrimSpace(desired.Trust.CACertPEM) != "" {
		if !observed.CATrusted {
			d.Drift = append(d.Drift, "ca_missing")
			d.Actions = append(d.Actions, Action{
				ID:   nextID(ActionInstallCA),
				Type: ActionInstallCA,
			})
		} else if fp != "" && observed.CAFingerprint != "" && !strings.EqualFold(observed.CAFingerprint, fp) {
			d.Drift = append(d.Drift, "ca_fingerprint_mismatch")
			d.Actions = append(d.Actions, Action{
				ID:   nextID(ActionInstallCA),
				Type: ActionInstallCA,
			})
		}
	}

	// W5 sitting: the live interception CA can appear or change while the appliance CA stays the
	// same (an agent enrolled before its box offered one). Install it when this PC does not trust
	// that exact CA. The action verifies the box signature; this only decides that it runs.
	if !hasAction(d, ActionInstallCA) {
		if pemText := strings.TrimSpace(desired.Trust.InterceptionCAPEM); pemText != "" {
			if want, err := CertFingerprintSHA256([]byte(pemText)); err == nil &&
				!strings.EqualFold(want, strings.TrimSpace(observed.InterceptionCAFingerprint)) {
				d.Drift = append(d.Drift, "interception_ca_missing")
				d.Actions = append(d.Actions, Action{ID: nextID(ActionInstallCA), Type: ActionInstallCA})
			}
		}
	}

	// A CA rotation (W2-PF15): a staged CA the pin does not hold yet, or a held one the appliance no
	// longer stages. The action verifies everything; this only decides that it runs.
	if !hasAction(d, ActionInstallCA) {
		wantNext := ""
		if n := desired.Trust.NextCA; n != nil && strings.TrimSpace(n.CACertPEM) != "" {
			wantNext = strings.ToLower(strings.TrimSpace(n.CASHA256))
			if wantNext == "" {
				wantNext = "?"
			}
		}
		if wantNext != strings.ToLower(observed.NextCASHA256) {
			d.Actions = append(d.Actions, Action{ID: nextID(ActionInstallCA), Type: ActionInstallCA})
		}
	}

	dnsMode := strings.ToLower(strings.TrimSpace(desired.DNS.Mode))
	if dnsMode == "" {
		dnsMode = "none"
	}
	obsDNS := strings.ToLower(strings.TrimSpace(observed.DNSMode))
	if obsDNS == "" {
		obsDNS = "none"
	}
	if dnsMode != obsDNS {
		if dnsMode != "none" || obsDNS != "none" {
			if dnsMode != "none" {
				d.Drift = append(d.Drift, "dns_drift")
			}
			d.Actions = append(d.Actions, Action{
				ID:   nextID(ActionApplyDNS),
				Type: ActionApplyDNS,
				Meta: map[string]string{"mode": dnsMode},
			})
		}
	}

	wantFW := FirewallFingerprint(desired)
	obsFW := strings.TrimSpace(observed.FirewallFingerprint)
	if wantFW != obsFW {
		if wantFW != "" {
			d.Drift = append(d.Drift, "firewall_drift")
		}
		en := "0"
		if desired.Firewall.Enabled {
			en = "1"
		}
		d.Actions = append(d.Actions, Action{
			ID:   nextID(ActionApplyFirewall),
			Type: ActionApplyFirewall,
			Meta: map[string]string{"enabled": en, "fp": wantFW},
		})
	}

	if hasBrowserPolicy(desired.Browser) && !observed.BrowserOK {
		d.Drift = append(d.Drift, "browser_policy_drift")
		d.Actions = append(d.Actions, Action{
			ID:   nextID(ActionApplyBrowser),
			Type: ActionApplyBrowser,
		})
	}

	installed := map[string]struct{}{}
	for _, row := range observed.InstalledBrowsers {
		id := strings.ToLower(strings.TrimSpace(row.ID))
		if id != "" {
			installed[id] = struct{}{}
		}
	}
	for _, pkg := range desired.Software.Browsers {
		id := strings.ToLower(strings.TrimSpace(pkg.ID))
		if id == "" || id == "edge" || strings.TrimSpace(pkg.URL) == "" || strings.TrimSpace(pkg.SHA256) == "" {
			continue
		}
		if _, ok := installed[id]; ok {
			continue
		}
		d.Drift = append(d.Drift, "software_missing_"+id)
		d.Actions = append(d.Actions, Action{
			ID:   nextID(ActionInstallSoftware),
			Type: ActionInstallSoftware,
			Meta: map[string]string{
				"id":      id,
				"version": pkg.Version,
				"sha256":  pkg.SHA256,
				"url":     pkg.URL,
			},
		})
	}

	if desired.DLP.Visibility && observed.DLPSpoolDepth > 0 {
		d.Actions = append(d.Actions, Action{
			ID:   nextID(ActionFlushDLP),
			Type: ActionFlushDLP,
			Meta: map[string]string{"depth": fmt.Sprintf("%d", observed.DLPSpoolDepth)},
		})
	}

	if observed.AppliedVersion != desired.Version {
		d.Actions = append(d.Actions, Action{
			ID:   nextID(ActionReportHealth),
			Type: ActionReportHealth,
		})
	}

	if len(d.Actions) == 0 {
		d.Actions = append(d.Actions, Action{ID: nextID(ActionNoop), Type: ActionNoop})
	}
	return d
}

func hasAction(d Diff, t ActionType) bool {
	for _, a := range d.Actions {
		if a.Type == t {
			return true
		}
	}
	return false
}

func hasBrowserPolicy(browser BrowserPolicy) bool {
	return len(browser.Edge) > 0 || len(browser.Chrome) > 0 || len(browser.Firefox) > 0 || len(browser.Brave) > 0
}
