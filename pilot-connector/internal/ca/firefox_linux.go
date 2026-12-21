//go:build linux

package ca

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Firefox does not read the system trust store on Linux; it reads enterprise policies. The agent
// trusts its CAs there with Certificates.Install (a file per CA, next to policies.json so the snap,
// which may read only its policies folder, can open it) and asks for ImportEnterpriseRoots where
// the key is absent (it never flips a value someone set). The policy file is shared with the
// network area (Proxy, DNSOverHTTPS): every writer changes only its own keys and keeps the rest.
//
// SysConfD decides the file: /etc/<app name>/policies/policies.json. "firefox" for the Mozilla
// .deb, the Ubuntu .deb and the Ubuntu snap; "firefox-esr" for Debian's firefox-esr.
type firefoxFlavour struct {
	name, marker, policies string
}

var firefoxFlavours = []firefoxFlavour{
	{"firefox (deb)", "/usr/lib/firefox/firefox", "/etc/firefox/policies/policies.json"},
	{"firefox (snap)", "/snap/firefox/current", "/etc/firefox/policies/policies.json"},
	{"firefox-esr (deb)", "/usr/lib/firefox-esr/firefox-esr", "/etc/firefox-esr/policies/policies.json"},
}

// firefoxTarget is one policies.json some installed Firefox reads (real path).
type firefoxTarget struct {
	flavours []string
	policies string
}

// firefoxTargets lists the policy files of the Firefox builds installed here; none installed, none.
func firefoxTargets() []firefoxTarget {
	var out []firefoxTarget
	for _, f := range firefoxFlavours {
		if !exists(sysPath(f.marker)) {
			continue
		}
		found := false
		for i := range out {
			if out[i].policies == f.policies {
				out[i].flavours = append(out[i].flavours, f.name)
				found = true
			}
		}
		if !found {
			out = append(out, firefoxTarget{flavours: []string{f.name}, policies: f.policies})
		}
	}
	return out
}

// readPolicies reads policies.json as a JSON object, numbers kept as written. A file that is not a
// JSON object is an error: the agent never overwrites what it cannot read.
func readPolicies(real string) (doc map[string]any, found bool, err error) {
	raw, err := os.ReadFile(sysPath(real))
	if os.IsNotExist(err) {
		return map[string]any{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return nil, true, fmt.Errorf("%s is not a JSON object; left as is", real)
	}
	return doc, true, nil
}

// object returns parent[key] as an object, creating it when absent; another type is an error.
func object(parent map[string]any, key, where string) (map[string]any, error) {
	v, ok := parent[key]
	if !ok {
		m := map[string]any{}
		parent[key] = m
		return m, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: %q is not an object; left as is", where, key)
	}
	return m, nil
}

func installList(certs map[string]any, where string) ([]any, error) {
	v, ok := certs["Install"]
	if !ok {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: Certificates.Install is not a list; left as is", where)
	}
	return list, nil
}

func writePolicies(real string, doc map[string]any) error {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(sysPath(real), append(raw, '\n'), 0o644)
}

// missingDirs lists the folders MkdirAll would create for dir (real paths), deepest first.
func missingDirs(dir string) []string {
	var out []string
	for d := dir; d != "/" && d != "." && !exists(sysPath(d)); d = filepath.Dir(d) {
		out = append(out, d)
	}
	return out
}

// addFirefox makes one Firefox policy trust the CA. The manifest records the file and what the
// agent may undo before anything is written.
func addFirefox(m *trustManifest, e *manifestCA, t firefoxTarget, der []byte) error {
	dir := filepath.Dir(t.policies)
	certFile := filepath.Join(dir, caFileName(e.SHA256))
	doc, found, err := readPolicies(t.policies)
	if err != nil {
		return err
	}
	pol, err := object(doc, "policies", t.policies)
	if err != nil {
		return err
	}
	certs, err := object(pol, "Certificates", t.policies)
	if err != nil {
		return err
	}
	list, err := installList(certs, t.policies)
	if err != nil {
		return err
	}
	rec := m.policy(t.policies)
	if rec == nil {
		rec = &firefoxPolicyEntry{Policies: t.policies, CreatedFile: !found, CreatedDirs: missingDirs(dir)}
		m.Firefox = append(m.Firefox, rec)
	}
	_, hasImport := certs["ImportEnterpriseRoots"]
	if !hasImport {
		rec.AddedImportEnterpriseRoots = true
	}
	addUnique(&e.Firefox, certFile)
	if err := m.save(); err != nil {
		return err
	}

	if err := os.MkdirAll(sysPath(dir), 0o755); err != nil {
		return err
	}
	if _, err := writeCertIfDifferent(sysPath(certFile), der); err != nil {
		return err
	}
	changed := false
	if !containsString(list, certFile) {
		certs["Install"] = append(list, certFile)
		changed = true
	}
	if !hasImport {
		certs["ImportEnterpriseRoots"] = true
		changed = true
	}
	if !changed {
		return nil
	}
	return writePolicies(t.policies, doc)
}

func containsString(list []any, s string) bool {
	for _, v := range list {
		if str, ok := v.(string); ok && str == s {
			return true
		}
	}
	return false
}

// firefoxHolds reports whether every installed Firefox's policy installs this exact certificate
// (a Certificates.Install entry whose file holds it). It reads the policy and the file; whether
// Firefox applied them shows only in about:policies (Lab L).
func firefoxHolds(der []byte) (bool, string) {
	targets := firefoxTargets()
	if len(targets) == 0 {
		return true, ""
	}
	var where []string
	for _, t := range targets {
		if ok, why := policyHolds(t.policies, der); !ok {
			return false, fmt.Sprintf("Firefox (%s): %s", strings.Join(t.flavours, ", "), why)
		}
		where = append(where, t.policies)
	}
	return true, "Firefox policy (" + strings.Join(where, ", ") + ")"
}

func policyHolds(real string, der []byte) (bool, string) {
	doc, found, err := readPolicies(real)
	if err != nil {
		return false, err.Error()
	}
	if !found {
		return false, real + " does not exist"
	}
	pol, _ := doc["policies"].(map[string]any)
	certs, _ := pol["Certificates"].(map[string]any)
	list, _ := certs["Install"].([]any)
	for _, v := range list {
		name, ok := v.(string)
		if !ok || name == "" {
			continue
		}
		var candidates []string
		if filepath.IsAbs(name) {
			candidates = []string{name}
		} else {
			// Bare names: the system folders Firefox searches (the per-user ~/.mozilla/certificates
			// cannot be checked from here and does not count).
			candidates = []string{"/usr/lib/mozilla/certificates/" + name, "/usr/lib64/mozilla/certificates/" + name}
		}
		for _, c := range candidates {
			if fileHoldsDER(sysPath(c), der) {
				return true, ""
			}
		}
	}
	return false, real + " does not install it (Certificates.Install)"
}

// removeFirefoxCA takes the agent's file for one CA out of a policy's Certificates.Install and
// deletes it, only while it still holds that CA.
func removeFirefoxCA(e *manifestCA, certFile string, res *TrustPurgeResult) {
	real := filepath.Join(filepath.Dir(certFile), "policies.json")
	if doc, found, err := readPolicies(real); err != nil {
		res.Failed = append(res.Failed, err.Error())
	} else if found {
		pol, _ := doc["policies"].(map[string]any)
		certs, _ := pol["Certificates"].(map[string]any)
		if list, ok := certs["Install"].([]any); ok && containsString(list, certFile) {
			kept := make([]any, 0, len(list))
			for _, v := range list {
				if s, ok := v.(string); ok && s == certFile {
					continue
				}
				kept = append(kept, v)
			}
			if len(kept) == 0 {
				delete(certs, "Install")
			} else {
				certs["Install"] = kept
			}
			if err := writePolicies(real, doc); err != nil {
				res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", real, err))
			} else {
				res.Removed = append(res.Removed, fmt.Sprintf("%s: Certificates.Install entry %s", real, certFile))
			}
		}
	}
	removeOurFile(certFile, e.SHA256, res)
}

// undoFirefoxPolicy (purge) takes back ImportEnterpriseRoots if the agent added it and it is still
// true, drops what became empty, and deletes the file and folders only if the agent created them
// and nothing else is left in them.
func undoFirefoxPolicy(p *firefoxPolicyEntry, res *TrustPurgeResult) {
	doc, found, err := readPolicies(p.Policies)
	if err != nil {
		res.Failed = append(res.Failed, err.Error())
		return
	}
	if found {
		changed := false
		pol, _ := doc["policies"].(map[string]any)
		certs, _ := pol["Certificates"].(map[string]any)
		if certs != nil && p.AddedImportEnterpriseRoots {
			if v, ok := certs["ImportEnterpriseRoots"].(bool); ok && v {
				delete(certs, "ImportEnterpriseRoots")
				changed = true
				res.Removed = append(res.Removed, p.Policies+": Certificates.ImportEnterpriseRoots")
			}
		}
		if certs != nil && len(certs) == 0 {
			delete(pol, "Certificates")
			changed = true
		}
		_, hasPolicies := doc["policies"]
		emptyDoc := len(doc) == 0 || (len(doc) == 1 && hasPolicies && pol != nil && len(pol) == 0)
		switch {
		case emptyDoc && p.CreatedFile:
			if err := os.Remove(sysPath(p.Policies)); err != nil {
				res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", p.Policies, err))
			} else {
				res.Removed = append(res.Removed, p.Policies+" (created by the agent, now empty)")
			}
		case changed:
			if err := writePolicies(p.Policies, doc); err != nil {
				res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", p.Policies, err))
			}
		}
		if !emptyDoc {
			res.Left = append(res.Left, p.Policies+": policies the agent did not add are kept")
		}
	}
	for _, d := range p.CreatedDirs {
		if os.Remove(sysPath(d)) == nil { // only succeeds when empty
			res.Removed = append(res.Removed, d+" (folder created by the agent)")
		}
	}
}
