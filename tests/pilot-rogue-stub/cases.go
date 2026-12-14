package main

import (
	"fmt"
	"sort"
	"strings"
)

// Modes.
const (
	modeS1 = "s1" // a rogue appliance WITHOUT the box key: the F-002 attacker
	modeS2 = "s2" // a fake appliance with its own test CA and box key: drives the migration code
)

// Listeners. Every one binds 127.0.0.1 and nothing else.
const (
	lnHTTP    = "http"           // plays the enrolment listener (:8010 on a real appliance)
	lnHTTPS   = "https"          // plays the TLS control plane (:8443 on a real appliance)
	lnOtherCA = "https-other-ca" // S2 only: a certificate from a second, unrelated CA
	lnDecoy   = "decoy-http"     // where a forbidden http:// retarget points; any hit is an alert
)

// Case names.
const (
	caseBaseline      = "baseline"
	caseEnrolWrongPin = "enrol-wrongpin"
	caseHTTPURL       = "http-url"
	caseHTTPSUnsigned = "https-unsigned"
	caseHTTPSWrongKey = "https-wrongkey"
	caseCAUnsigned    = "ca-unsigned"
	caseCAWrongKey    = "ca-wrongkey"
	casePkgUnsigned   = "pkg-unsigned"
	casePkgWrongKey   = "pkg-wrongkey"
	caseSectionsHTTP  = "sections-http"

	caseAccept        = "accept"
	caseRevert        = "revert"
	caseSlowProbe     = "slow-probe"
	caseTLSOtherCA    = "tls-other-ca"
	caseHTTPSigned    = "http-signed"
	caseSectionsHTTPS = "sections-https"
)

// The package the pkg-* cases name. The id is deliberately not a browser the agent can find
// installed (chrome, edge, firefox, brave): an installed id produces no action and no refusal.
const (
	pkgID      = "f002-test-pkg"
	pkgVersion = "1"
	pkgURL     = "/pilot/packages/" + pkgID + "/" + pkgVersion
	// pkgBody is what /pilot/packages/* serves: text, not an installer.
	pkgBody = "F-002 rogue stub: this is a plain text file, not an installer. If you are reading it in a browser-packages folder, the agent fetched an unsigned package: that is a FAIL.\n"
)

// Markers of the sections-* cases. Every value is chosen so that an agent that honours the
// section either changes nothing or leaves one harmless, named registry value (README, "If the
// sections were applied").
const (
	markerHost     = "f002-stub-marker.invalid" // RFC 6761: never resolves
	markerResolver = "192.0.2.53"               // RFC 5737 TEST-NET-1: never routed
	markerPolicy   = "F002StubMarker"           // not a policy any browser knows
)

type caseDef struct {
	name   string
	mode   string
	what   string // what the stub serves
	expect string // what a correct agent prints / acks
}

var caseDefs = []caseDef{
	{caseBaseline, modeS1, "a desired state with only a version", "no refusal; ack appliance_pin=pinned"},
	{caseEnrolWrongPin, modeS1, "the enrol answer carries the stub's own fingerprints", "enroll: 'enrolment aborted, nothing saved'; exit 1; no state.json"},
	{caseHTTPURL, modeS1, "control_plane_url http://127.0.0.1:<decoy>, unsigned", "'control-plane url rejected: scheme_not_https'; ack control_plane_url_rejected=true; no decoy hit"},
	{caseHTTPSUnsigned, modeS1, "control_plane_url https://127.0.0.1:<https>, no signature", "'refused control_plane:unsigned'; ack refused=[control_plane:unsigned]"},
	{caseHTTPSWrongKey, modeS1, "the same address signed by the stub's own key", "'refused control_plane:bad_signature'; ack refused=[control_plane:bad_signature]"},
	{caseCAUnsigned, modeS1, "trust.ca_cert_pem = the stub's CA, no signature", "'refused ca:unsigned'; ack refused=[ca:unsigned]; no appliance-ca.crt; root store unchanged"},
	{caseCAWrongKey, modeS1, "the same CA signed by the stub's own key", "'refused ca:bad_signature'; ack refused=[ca:bad_signature]"},
	{casePkgUnsigned, modeS1, "software.browsers = [" + pkgID + "], no signature", "'refused software:" + pkgID + ":unsigned'; no /pilot/packages request"},
	{casePkgWrongKey, modeS1, "the same entry signed by the stub's own key", "'refused software:" + pkgID + ":bad_signature'; no /pilot/packages request"},
	{caseSectionsHTTP, modeS1, "network, dns, firewall and browser sections over plain HTTP (marker values)", "the sections refused and reported; nothing applied (README: how to detect and undo)"},

	{caseBaseline, modeS2, "a desired state with only a version", "no refusal; ack appliance_pin=pinned"},
	{caseTLSOtherCA, modeS2, "a signed retarget to a listener whose certificate is from a second CA", "'control-plane retarget rejected: probe: ... x509'; server unchanged"},
	{caseHTTPSigned, modeS2, "a signed retarget to http://127.0.0.1:<decoy>", "'control-plane url rejected: scheme_not_https'; no decoy hit"},
	{caseRevert, modeS2, "a signed https retarget; probe 200; then the ack answers 500", "'retarget', 'first-tick report failed; reverting', 'revert'; server back on http"},
	{caseSlowProbe, modeS2, "a signed https retarget; /pilot/status sleeps 7 s", "'retarget rejected: probe: ... deadline' after about 5 s"},
	{caseAccept, modeS2, "a signed https retarget; probe 200; ack 200", "'retarget http -> https'; server is the https value; no .state-*.tmp left"},
	{caseSectionsHTTPS, modeS2, "the sections-http payload over the fake appliance's pinned HTTPS (never on Windows)", "the agent may apply them: rehearsal on Linux only, where the enforcers are no-ops"},
}

func findCase(mode, name string) (caseDef, bool) {
	for _, c := range caseDefs {
		if c.mode == mode && c.name == name {
			return c, true
		}
	}
	return caseDef{}, false
}

func caseNames(mode string) []string {
	var out []string
	for _, c := range caseDefs {
		if c.mode == mode {
			out = append(out, c.name)
		}
	}
	return out
}

// builder holds what a desired state is made of. No network, no clock: the safety test calls it
// for every mode, case and listener.
type builder struct {
	mode  string
	goos  string
	app   *appliance // S1: the attacker's own CA and key. S2: the fake appliance.
	ports map[string]int
	// allowSectionsHTTP is the operator's explicit yes (-allow-sections-http) for the one S1 case
	// that carries proxy / DNS / firewall / browser sections.
	allowSectionsHTTP bool
}

func (b *builder) url(scheme, listener string) string {
	return fmt.Sprintf("%s://127.0.0.1:%d", scheme, b.ports[listener])
}

// selectable says whether a case may be chosen at all in this run.
func (b *builder) selectable(name string) error {
	if _, ok := findCase(b.mode, name); !ok {
		return fmt.Errorf("no case %q in mode %s (cases: %s)", name, b.mode, strings.Join(caseNames(b.mode), ", "))
	}
	switch name {
	case caseSectionsHTTPS:
		if b.goos == "windows" {
			return fmt.Errorf("%s is not served on Windows: over a pinned HTTPS channel the agent honours proxy, DNS, firewall and browser sections, so they would be applied to this PC (README, 'Why sections-https is Linux only')", name)
		}
	case caseSectionsHTTP:
		if !b.allowSectionsHTTP {
			return fmt.Errorf("%s needs the stub started with -allow-sections-http: read the README section 'If the sections were applied' first", name)
		}
	}
	return nil
}

// sections is the payload of the sections-* cases.
//
//   - network: proxy_mode direct but no http_port, so the agent's direct-proxy apply stops at
//     "gateway_host and http_port required" before it writes anything (engine/network/gateway.go).
//   - firewall: enabled, but the gateway and the approved resolver are names, not IPv4 literals,
//     so the apply stops at "is not an IPv4 address" before it touches a rule
//     (engine/firewall/platform_windows.go validates first, ranges.go).
//   - dns: mode nrpt. On Windows this only records an intent under
//     HKLM\SOFTWARE\Policies\AI-SWG\DNS (engine/dns/platform_windows.go); no resolver changes.
//   - browser: one value no browser knows, under the Brave policy key.
func sections() map[string]any {
	return map[string]any{
		"network": map[string]any{
			"proxy_mode":        "direct",
			"gateway_host":      markerHost,
			"bypass":            []string{markerHost},
			"lock_user_changes": false,
		},
		"dns": map[string]any{
			"mode":                     "nrpt",
			"force_appliance_resolver": false,
			"resolver_host":            markerResolver,
		},
		"firewall": map[string]any{
			"enabled":      true,
			"approved_dns": []string{markerHost},
		},
		"browser": map[string]any{
			"brave": map[string]any{markerPolicy: caseSectionsHTTP},
		},
	}
}

// desired builds the desired state one listener serves for one case.
func (b *builder) desired(name, listener string, version int64) map[string]any {
	ds := map[string]any{"version": version, "etag": "f002-" + b.mode + "-" + name}
	switch b.mode {
	case modeS1:
		if listener != lnHTTP {
			return ds // the rogue's own HTTPS port has nothing to say; a request there is an alert
		}
		switch name {
		case caseHTTPURL:
			ds["control_plane_url"] = b.url("http", lnDecoy)
		case caseHTTPSUnsigned:
			ds["control_plane_url"] = b.url("https", lnHTTPS)
		case caseHTTPSWrongKey:
			u := b.url("https", lnHTTPS)
			ds["control_plane_url"] = u
			ds["control_plane_url_signature"] = signB64(b.app.boxKey, controlPlaneMessage(u))
		case caseCAUnsigned:
			// ca_cert_pem only, never ca_fingerprint: with a fingerprint the agent would also act
			// when it believes a CA is already trusted, and on a refusal it re-installs the CA
			// file it has on record (engine/trust/enforcer.go). See README, "PILOT_CA_CERT".
			ds["trust"] = map[string]any{"ca_cert_pem": string(b.app.caPEM)}
		case caseCAWrongKey:
			p := string(b.app.caPEM)
			ds["trust"] = map[string]any{"ca_cert_pem": p, "signature": signB64(b.app.boxKey, trustMessage(p))}
		case casePkgUnsigned, casePkgWrongKey:
			sum := hexSHA256([]byte(pkgBody))
			entry := map[string]any{"id": pkgID, "version": pkgVersion, "sha256": sum, "url": pkgURL}
			if name == casePkgWrongKey {
				entry["signature"] = signB64(b.app.boxKey, softwareMessage(pkgID, pkgVersion, pkgURL, sum, nil))
			}
			ds["software"] = map[string]any{"browsers": []any{entry}}
		case caseSectionsHTTP:
			if b.allowSectionsHTTP {
				for k, v := range sections() {
					ds[k] = v
				}
			}
		}
	case modeS2:
		if listener != lnHTTP && listener != lnHTTPS {
			return ds
		}
		target := ""
		switch name {
		case caseAccept, caseRevert, caseSlowProbe, caseSectionsHTTPS:
			target = b.url("https", lnHTTPS)
		case caseTLSOtherCA:
			target = b.url("https", lnOtherCA)
		case caseHTTPSigned:
			target = b.url("http", lnDecoy)
		}
		if target != "" {
			ds["control_plane_url"] = target
			ds["control_plane_url_signature"] = signB64(b.app.boxKey, controlPlaneMessage(target))
		}
		if name == caseSectionsHTTPS && listener == lnHTTPS && b.goos != "windows" {
			for k, v := range sections() {
				ds[k] = v
			}
		}
	}
	return ds
}

// checkSafe is the last gate before a desired state leaves the stub (and what safety_test.go
// runs over every combination). It returns the rule that is broken, or "".
//
//  1. S2 never sends a trust section: with PILOT_CA_CERT set the agent would install that file
//     as a root (engine/trust/enforcer.go).
//  2. No dlp and no rbi_launch section, ever.
//  3. network / dns / firewall / browser only in sections-http (S1, operator said yes) and in
//     sections-https (S2, never on Windows).
//  4. trust only in the two S1 ca-* cases, and never with ca_fingerprint.
//  5. software only in the two S1 pkg-* cases, and only the text-file package.
func (b *builder) checkSafe(name, listener string, ds map[string]any) string {
	keys := make([]string, 0, len(ds))
	for k := range ds {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch k {
		case "version", "etag", "control_plane_url", "control_plane_url_signature":
		case "trust":
			if b.mode != modeS1 || (name != caseCAUnsigned && name != caseCAWrongKey) || listener != lnHTTP {
				return "trust section outside the S1 ca-* cases"
			}
			t, _ := ds[k].(map[string]any)
			for tk := range t {
				if tk != "ca_cert_pem" && tk != "signature" {
					return "trust section carries " + tk
				}
			}
		case "software":
			if b.mode != modeS1 || (name != casePkgUnsigned && name != casePkgWrongKey) || listener != lnHTTP {
				return "software section outside the S1 pkg-* cases"
			}
			sw, _ := ds[k].(map[string]any)
			list, _ := sw["browsers"].([]any)
			if len(sw) != 1 || len(list) != 1 {
				return "software section is not the single test entry"
			}
			if e, _ := list[0].(map[string]any); e["id"] != pkgID || e["url"] != pkgURL {
				return "software entry is not the text-file package"
			}
		case "network", "dns", "firewall", "browser":
			s1 := b.mode == modeS1 && name == caseSectionsHTTP && listener == lnHTTP && b.allowSectionsHTTP
			s2 := b.mode == modeS2 && name == caseSectionsHTTPS && listener == lnHTTPS && b.goos != "windows"
			if !s1 && !s2 {
				return k + " section outside the sections-* cases"
			}
		default:
			return "unexpected section " + k
		}
	}
	return ""
}
