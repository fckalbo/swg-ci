//go:build linux

package ca

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// trustManifestFile, in the state directory (root 0700), lists every trust change the agent made
// on this machine. It is written BEFORE each change, so a stop between the two leaves a record and
// never an unrecorded CA. Uninstall and purge remove only what it lists, and only while the file
// still holds that exact certificate (W7-LINUX L3; the Windows thumbprint rule, W6-F).
const trustManifestFile = "trust-manifest.json"

// trustMu serialises manifest changes inside the agent (reconcile, CLI); purge runs with the service stopped.
var trustMu sync.Mutex

type trustManifest struct {
	Version int                   `json:"version"`
	Kind    string                `json:"kind"`
	CAs     []*manifestCA         `json:"cas"`
	Firefox []*firefoxPolicyEntry `json:"firefox_policies,omitempty"`
}

// manifestCA is one CA the agent put in the machine's trust stores.
type manifestCA struct {
	SHA256  string `json:"sha256"` // of the DER: what decides
	SHA1    string `json:"sha1"`   // the Windows thumbprint Uninstall names a CA by
	Subject string `json:"subject"`
	PEM     string `json:"pem"` // public certificate, for the session helper's NSS order
	// Roles are the agent files it came from (appliance, next, interception, interception-next).
	// For people reading the manifest; never used to decide.
	Roles    []string `json:"roles,omitempty"`
	System   string   `json:"system_file,omitempty"`   // anchor file the agent wrote (real path)
	Firefox  []string `json:"firefox_files,omitempty"` // cert files next to a Firefox policies.json
	Nickname string   `json:"nss_nickname"`
	// RemovedAt: taken out of the machine stores (Uninstall). Session helpers are still ordered to
	// take it out of users' NSS databases; purge removes the entry.
	RemovedAt string `json:"removed_at,omitempty"`
}

// firefoxPolicyEntry is a Firefox policies.json the agent changed, and what it may undo there.
type firefoxPolicyEntry struct {
	Policies                   string   `json:"policies"` // real path
	CreatedFile                bool     `json:"created_file,omitempty"`
	CreatedDirs                []string `json:"created_dirs,omitempty"` // deepest first
	AddedImportEnterpriseRoots bool     `json:"added_import_enterprise_roots,omitempty"`
}

func manifestPath() string { return filepath.Join(state.Dir(), trustManifestFile) }

// loadManifest reads the manifest; none yet is an empty one. A manifest that cannot be read is an
// error: the agent then neither adds (it could not record) nor removes (it could not prove).
func loadManifest() (*trustManifest, error) {
	m := &trustManifest{Version: 1, Kind: "amastan-agent-trust"}
	raw, err := os.ReadFile(manifestPath())
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("trust manifest: %w", err)
	}
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("trust manifest %s is not valid JSON: %w", manifestPath(), err)
	}
	if m.Version != 1 || m.Kind != "amastan-agent-trust" {
		return nil, fmt.Errorf("trust manifest %s: unknown version or kind", manifestPath())
	}
	return m, nil
}

func (m *trustManifest) save() error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(manifestPath(), raw, 0o600)
}

func (m *trustManifest) ca(sum string) *manifestCA {
	for _, e := range m.CAs {
		if e.SHA256 == sum {
			return e
		}
	}
	return nil
}

// recordCA adds the CA (or brings back one that was removed) and the role it came in as.
func (m *trustManifest) recordCA(c *x509.Certificate, role string) *manifestCA {
	sum := sha256Hex(c.Raw)
	e := m.ca(sum)
	if e == nil {
		e = &manifestCA{
			SHA256:   sum,
			SHA1:     sha1Hex(c.Raw),
			Subject:  subjectOf(c),
			PEM:      string(certPEM(c.Raw)),
			Nickname: nssNickname(sum),
		}
		m.CAs = append(m.CAs, e)
	}
	e.RemovedAt = ""
	addUnique(&e.Roles, role)
	return e
}

func (m *trustManifest) policy(real string) *firefoxPolicyEntry {
	for _, p := range m.Firefox {
		if p.Policies == real {
			return p
		}
	}
	return nil
}

func addUnique(list *[]string, v string) bool {
	for _, x := range *list {
		if x == v {
			return false
		}
	}
	*list = append(*list, v)
	return true
}

// roleOf names the agent file a CA came from: the bundle and appliance-ca.crt are the appliance
// CA; the others are the file names in internal/engine/trust (NextCAFile, InterceptionCAFile,
// NextInterceptionCAFile).
func roleOf(caPath string) string {
	switch strings.ToLower(filepath.Base(caPath)) {
	case "ca.crt", "appliance-ca.crt":
		return "appliance"
	case "appliance-ca-next.crt":
		return "next"
	case "interception-ca.crt":
		return "interception"
	case "interception-ca-next.crt":
		return "interception-next"
	}
	return "other"
}

func nowText() string { return host.Now().UTC().Format(time.RFC3339) }

// InstallManifestEntry is one thing the trust area added to this machine, for L1's install
// manifest and its Removed / Left lists. PurgeTrust undoes all of them in one call.
type InstallManifestEntry struct {
	Area   string `json:"area"` // always "trust"
	Kind   string `json:"kind"` // trust-manifest | system-ca | firefox-ca-file | firefox-policy | nss-ca | nss-report
	Path   string `json:"path"` // real path (for nss-ca: the NSS nickname)
	SHA256 string `json:"sha256,omitempty"`
	Note   string `json:"note,omitempty"`
}

// TrustInstallManifest lists what the trust area added, from its manifest (W7-LINUX L3 item 5).
func TrustInstallManifest() ([]InstallManifestEntry, error) {
	trustMu.Lock()
	defer trustMu.Unlock()
	m, err := loadManifest()
	if err != nil {
		return nil, err
	}
	out := []InstallManifestEntry{{Area: "trust", Kind: "trust-manifest", Path: manifestPath(),
		Note: "the trust area's own record; PurgeTrust deletes it last, and keeps it when something could not be removed"}}
	for _, e := range m.CAs {
		if e.System != "" {
			out = append(out, InstallManifestEntry{Area: "trust", Kind: "system-ca", Path: e.System, SHA256: e.SHA256,
				Note: strings.Join(e.Roles, ",")})
		}
		for _, f := range e.Firefox {
			out = append(out, InstallManifestEntry{Area: "trust", Kind: "firefox-ca-file", Path: f, SHA256: e.SHA256})
		}
		out = append(out, InstallManifestEntry{Area: "trust", Kind: "nss-ca", Path: e.Nickname, SHA256: e.SHA256,
			Note: "per-user Chrome/Chromium NSS; the session helper adds and removes it, purge uses runuser"})
	}
	for _, p := range m.Firefox {
		note := "Certificates.Install entries naming the agent's files"
		if p.AddedImportEnterpriseRoots {
			note += "; Certificates.ImportEnterpriseRoots"
		}
		if p.CreatedFile {
			note += "; the file itself (created by the agent)"
		}
		out = append(out, InstallManifestEntry{Area: "trust", Kind: "firefox-policy", Path: p.Policies, Note: note})
	}
	if names, err := os.ReadDir(nssReportDir()); err == nil {
		for _, n := range names {
			out = append(out, InstallManifestEntry{Area: "trust", Kind: "nss-report", Path: filepath.Join(nssReportDir(), n.Name())})
		}
	}
	return out, nil
}
