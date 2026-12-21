//go:build linux

package linuxpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

const (
	familyChromium = "chromium"
	familyFirefox  = "firefox"
)

// target is one place a browser reads machine policy from.
type target struct {
	family  string
	catalog string // which desired-state browser key set applies: chrome | brave | edge | firefox
	path    string
	// marker exists when the browser is installed; "" = always written, like the Windows HKLM
	// policy, so a later install starts managed.
	marker string
}

// targets: Chromium-family browsers read every *.json in their managed folder, so the agent owns
// one file there; Firefox reads one policies.json, which the agent merges by policy name (L3 trust
// adds Certificates to the same file). Paths marked "Lab L" are to be confirmed on the Linux PCs.
var targets = []target{
	// Google Chrome (deb; there is no Chrome snap).
	{familyChromium, "chrome", "/etc/opt/chrome/policies/managed/amastan.json", ""},
	// Debian's chromium deb.
	{familyChromium, "chrome", "/etc/chromium/policies/managed/amastan.json", "/usr/lib/chromium"},
	// Ubuntu's Chromium snap: read through its system-files plug (Lab L) ...
	{familyChromium, "chrome", "/etc/chromium-browser/policies/managed/amastan.json", "/snap/chromium"},
	// ... and its data folder; "current" follows the revision, and snapd copies the folder on refresh.
	{familyChromium, "chrome", "/var/snap/chromium/current/policies/managed/amastan.json", "/var/snap/chromium/current"},
	{familyChromium, "brave", "/etc/brave/policies/managed/amastan.json", "/opt/brave.com/brave"},
	{familyChromium, "edge", "/etc/opt/edge/policies/managed/amastan.json", "/opt/microsoft/msedge"},
	// Firefox: Mozilla's deb, the Ubuntu snap (system-files plug, Lab L) and the tarball read /etc/firefox.
	{familyFirefox, "firefox", "/etc/firefox/policies/policies.json", ""},
	// Debian's firefox-esr reads /etc/firefox-esr (Lab L).
	{familyFirefox, "firefox", "/etc/firefox-esr/policies/policies.json", "/usr/lib/firefox-esr"},
}

func (h *Host) installedTargets() []target {
	var out []target
	for _, t := range targets {
		if t.marker == "" || h.exists(t.marker) {
			out = append(out, t)
		}
	}
	return out
}

func isFirefoxFile(path string) bool { return filepath.Base(path) == "policies.json" }

// policyContainer parses a policy file and returns the document and the object the policies live
// in: the top level (Chromium) or "policies" (Firefox). A file that is not a JSON object is an
// error, and is never overwritten.
func policyContainer(path string, raw []byte) (map[string]any, map[string]any, error) {
	doc := map[string]any{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
			return nil, nil, fmt.Errorf("%s is not a JSON object, left as it is: %v", path, err)
		}
	}
	if !isFirefoxFile(path) {
		return doc, doc, nil
	}
	p, ok := doc["policies"]
	if !ok {
		c := map[string]any{}
		doc["policies"] = c
		return doc, c, nil
	}
	c, ok := p.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("%s: \"policies\" is not an object, left as it is", path)
	}
	return doc, c, nil
}

func marshalPolicy(doc map[string]any) ([]byte, error) {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// normal is v as JSON reads it back (numbers float64, objects map[string]any).
func normal(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return v
	}
	return out
}

// setPolicyKeys sets the policies area owns in t's file and keeps every other one. A foreign value
// it replaces is recorded and put back on uninstall; a policy the area set before and no longer
// sets is taken out. A foreign file is never replaced when it cannot be read as JSON.
func (h *Host) setPolicyKeys(m *Manifest, area string, t target, keys map[string]any) error {
	e := m.find(area, KindJSONKeys, t.path)
	if len(keys) == 0 && e == nil {
		return nil
	}
	raw, had, err := h.readFile(t.path)
	if err != nil {
		return fmt.Errorf("read %s: %w", t.path, err)
	}
	doc, container, err := policyContainer(t.path, raw)
	if err != nil {
		return err
	}
	touched := m.keysEntries(t.path) > 0
	created := !had || m.agentCreated(t.path)
	prior := map[string]json.RawMessage{}
	if e != nil {
		for _, k := range e.Keys {
			if _, still := keys[k]; still {
				continue
			}
			delete(container, k)
			if p, ok := e.Prior[k]; ok {
				var v any
				if json.Unmarshal(p, &v) == nil {
					container[k] = v
				}
			}
		}
	}
	names := make([]string, 0, len(keys))
	for k, v := range keys {
		if old, ok := container[k]; ok && m.owner(t.path, k) == "" {
			prior[k], _ = json.Marshal(old)
		}
		container[k] = normal(v)
		names = append(names, k)
	}
	sort.Strings(names)
	original := ""
	if had && !touched && !created {
		original = string(raw)
	}
	if len(names) == 0 {
		m.drop(area, KindJSONKeys, t.path)
		if len(container) == 0 && created && m.keysEntries(t.path) == 0 {
			_, err := h.removeFile(t.path)
			return err
		}
	}
	out, err := marshalPolicy(doc)
	if err != nil {
		return err
	}
	if _, err := h.writeFile(m, area, t.path, out); err != nil {
		return err
	}
	if len(names) > 0 {
		m.record(Entry{Area: area, Kind: KindJSONKeys, Path: t.path, Created: created, Keys: names, Prior: prior, Original: original})
	}
	return nil
}

// checkPolicyKeys reads t's file back: every policy in keys must hold its value, and no other
// policy file in a Chromium managed folder may set one of them otherwise (Chrome does not say
// which file wins).
func (h *Host) checkPolicyKeys(t target, keys map[string]any) []string {
	if len(keys) == 0 {
		return nil
	}
	raw, had, err := h.readFile(t.path)
	if err != nil {
		return []string{t.path + ": " + err.Error()}
	}
	if !had {
		return []string{t.path + ": missing"}
	}
	_, container, err := policyContainer(t.path, raw)
	if err != nil {
		return []string{err.Error()}
	}
	var why []string
	for _, k := range sortedKeys(keys) {
		if !reflect.DeepEqual(container[k], normal(keys[k])) {
			why = append(why, t.path+": "+k+" is not what the agent set")
		}
	}
	if t.family != familyChromium {
		return why
	}
	for _, other := range foreignPolicyFiles(h, t.path) {
		b, err := os.ReadFile(h.p(other))
		if err != nil {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(b, &doc) != nil {
			continue
		}
		for _, k := range sortedKeys(keys) {
			if v, ok := doc[k]; ok && !reflect.DeepEqual(v, normal(keys[k])) {
				why = append(why, t.path+": the foreign policy file "+filepath.Base(other)+" also sets "+k)
			}
		}
	}
	return why
}

// foreignPolicyFiles lists the other policy files in the Chromium managed folder of path.
func foreignPolicyFiles(h *Host, path string) []string {
	if isFirefoxFile(path) {
		return nil
	}
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(h.p(dir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.Name() != filepath.Base(path) && strings.HasSuffix(e.Name(), ".json") && e.Type().IsRegular() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// jsonShape: the Windows registry carries object policies as JSON text (Firefox DNSOverHTTPS);
// policy files carry the object itself.
func jsonShape(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	t := strings.TrimSpace(s)
	if (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")) && json.Valid([]byte(t)) {
		var out any
		if json.Unmarshal([]byte(t), &out) == nil {
			return out
		}
	}
	return v
}

// catalogFor translates the registry-shaped keys of sidecar browser_catalog/policy.py into policy
// file keys (no Linux shape is needed on the sidecar):
//   - ProxySettings is dropped for Chromium-family browsers: on Linux the network area writes the
//     real proxy object (the registry value 1/0 is not a Linux policy);
//   - DnsOverHttpsMode is dropped for Firefox: it is a Chromium policy, and Firefox would list it
//     as an error (its DoH policy is DNSOverHTTPS, which is kept).
func catalogFor(b domain.BrowserPolicy) map[string]map[string]any {
	chromium := func(in map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range in {
			if k != "ProxySettings" {
				out[k] = jsonShape(v)
			}
		}
		return out
	}
	firefox := map[string]any{}
	for k, v := range b.Firefox {
		if k != "DnsOverHttpsMode" {
			firefox[k] = jsonShape(v)
		}
	}
	return map[string]map[string]any{
		"chrome": chromium(b.Chrome), "brave": chromium(b.Brave), "edge": chromium(b.Edge), "firefox": firefox,
	}
}

// ApplyBrowser writes the appliance's browser policies (DoH off) into every installed browser's
// policy file, next to the proxy lock (parity row 21).
func (h *Host) ApplyBrowser(ctx context.Context, b domain.BrowserPolicy) error {
	mu.Lock()
	defer mu.Unlock()
	if err := h.needRoot(); err != nil {
		return err
	}
	m, err := h.load()
	if err != nil {
		return err
	}
	cat := catalogFor(b)
	var errs []error
	for _, t := range h.installedTargets() {
		if err := h.setPolicyKeys(m, "browser", t, cat[t.catalog]); err != nil {
			errs = append(errs, err)
		}
	}
	m.setApplied("browser", cat)
	if err := h.save(m); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// BrowserInPlace reads every installed browser's policy file back against what the agent last
// wrote; why names each one that differs.
func (h *Host) BrowserInPlace(ctx context.Context) (bool, []string) {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		return false, []string{err.Error()}
	}
	var cat map[string]map[string]any
	if !m.applied("browser", &cat) {
		return false, []string{"no browser policy was written on this PC"}
	}
	var why []string
	for _, t := range h.installedTargets() {
		why = append(why, h.checkPolicyKeys(t, cat[t.catalog])...)
	}
	return len(why) == 0, why
}
