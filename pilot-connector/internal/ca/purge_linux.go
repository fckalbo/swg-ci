//go:build linux

package ca

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// TrustPurgeResult is what a trust removal did, in the Windows uninstaller's words (W6-F).
type TrustPurgeResult struct {
	Removed []string `json:"removed"`
	Left    []string `json:"left"`
	Failed  []string `json:"failed"`
}

// PurgeTrust takes every CA the agent added back out of this machine (W7-LINUX L3 item 4): the
// users' NSS databases (as each user, through runuser, for the users whose session helper
// reported), the system store and the Firefox policies. Only CAs the trust manifest lists, by
// SHA-256, and a file only while it still holds that CA: the Windows thumbprint rule. Appliance-
// named CAs it did not add are listed under Left and never removed. L1's `apt purge` calls it as
// root with the service stopped, before it deletes the state directory (the manifest lives there).
// The manifest itself is deleted last, and kept when anything failed, so a second run can finish.
func PurgeTrust(ctx context.Context) TrustPurgeResult {
	var res TrustPurgeResult
	if host.Euid() != 0 {
		res.Failed = append(res.Failed, "trust purge needs root: nothing removed")
		return res
	}
	trustMu.Lock()
	defer trustMu.Unlock()
	m, err := loadManifest()
	if err != nil {
		res.Failed = append(res.Failed, "nothing removed: "+err.Error())
		res.Left = append(res.Left, lookAlikes(nil)...)
		return res
	}
	ours := map[string]bool{}
	order := NSSOrder{Trust: []NSSCA{}}
	for _, e := range m.CAs {
		ours[e.SHA256] = true
		order.Remove = append(order.Remove, NSSCA{SHA256: e.SHA256})
	}

	// 1. Users' NSS, while the manifest still names the CAs.
	for _, uid := range storedNSSUIDs() {
		if len(order.Remove) == 0 {
			break
		}
		name, home, err := host.LookupUser(ctx, uid)
		if err != nil {
			res.Left = append(res.Left, fmt.Sprintf("NSS databases of uid %d: user not found (%v), not checked", uid, err))
			continue
		}
		rep := ApplyNSS(ctx, runuserCertutil{user: name}, home, order)
		for _, db := range rep.Databases {
			for _, sum := range db.Removed {
				res.Removed = append(res.Removed, fmt.Sprintf("%s NSS %s (user %s): CA %s", db.Browser, db.Path, name, short(sum)))
			}
			for sum, why := range db.NotRemoved {
				res.Failed = append(res.Failed, fmt.Sprintf("%s NSS %s (user %s): CA %s: %s", db.Browser, db.Path, name, short(sum), why))
			}
			if db.Error != "" {
				res.Failed = append(res.Failed, fmt.Sprintf("%s NSS %s (user %s): %s", db.Browser, db.Path, name, db.Error))
			}
		}
		res.Left = append(res.Left, rep.Left...)
	}
	if len(m.CAs) > 0 {
		res.Left = append(res.Left, "NSS databases of users with no session-helper report were not checked")
	}

	// 2. The machine: system store and Firefox, every CA the agent ever added (removed or not).
	for _, e := range m.CAs {
		removeMachineCA(ctx, e, &res)
	}
	for _, p := range m.Firefox {
		undoFirefoxPolicy(p, &res)
	}
	for _, e := range m.CAs {
		if cs := certsIn([]byte(e.PEM)); len(cs) == 1 {
			if still, where := systemHolds(cs[0].Raw); still {
				res.Left = append(res.Left, fmt.Sprintf("CA %s (%s): the agent's files are gone, but the %s still holds it from a file the agent did not add",
					short(e.SHA256), e.Subject, where))
			}
		}
	}

	// 3. What looks like an appliance CA but was not added by the agent: listed, never removed.
	res.Left = append(res.Left, lookAlikes(ours)...)

	// 4. The records, last.
	if len(res.Failed) > 0 {
		res.Left = append(res.Left, manifestPath()+": kept because something could not be removed; run the purge again")
		return res
	}
	if err := os.RemoveAll(nssReportDir()); err != nil {
		res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", nssReportDir(), err))
	}
	if err := os.Remove(manifestPath()); err != nil && !os.IsNotExist(err) {
		res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", manifestPath(), err))
	} else if err == nil {
		res.Removed = append(res.Removed, manifestPath()+" (trust manifest)")
	}
	return res
}

// lookAlikes lists appliance-named CAs (subject or issuer CN, the Windows uninstaller's rule) that
// the system store or a Firefox policy still trusts and whose SHA-256 the agent did not record.
func lookAlikes(ours map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	// note lists one look-alike once per place it is trusted from (key); the bundle repeats the
	// anchor files, so it shares their key.
	note := func(key, sum, msg string) {
		if ours[sum] || seen[key+sum] {
			return
		}
		seen[key+sum] = true
		out = append(out, msg)
	}
	anchors := sysPath(debianAnchorDir)
	_ = filepath.WalkDir(anchors, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".crt") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		real := filepath.Join(debianAnchorDir, strings.TrimPrefix(path, anchors))
		for _, c := range certsIn(raw) {
			if looksLikeAppliance(c) {
				sum := sha256Hex(c.Raw)
				note("system:", sum, fmt.Sprintf("%s: %s (sha256 %s): appliance-named CA the agent did not add", real, subjectOf(c), short(sum)))
			}
		}
		return nil
	})
	for _, bundle := range systemBundles {
		raw, err := os.ReadFile(sysPath(bundle))
		if err != nil {
			continue
		}
		for _, c := range certsIn(raw) {
			if looksLikeAppliance(c) {
				sum := sha256Hex(c.Raw)
				note("system:", sum, fmt.Sprintf("%s: %s (sha256 %s): appliance-named CA in the system bundle, not added by the agent", bundle, subjectOf(c), short(sum)))
			}
		}
		break
	}
	for _, f := range firefoxFlavours {
		doc, found, err := readPolicies(f.policies)
		if err != nil || !found {
			continue
		}
		pol, _ := doc["policies"].(map[string]any)
		certs, _ := pol["Certificates"].(map[string]any)
		list, _ := certs["Install"].([]any)
		for _, v := range list {
			name, ok := v.(string)
			if !ok || !filepath.IsAbs(name) {
				continue
			}
			c, err := readCertFile(sysPath(name))
			if err != nil || !looksLikeAppliance(c) {
				continue
			}
			sum := sha256Hex(c.Raw)
			note(f.policies+name, sum, fmt.Sprintf("%s: Certificates.Install %s: %s (sha256 %s): appliance-named CA the agent did not add", f.policies, name, subjectOf(c), short(sum)))
		}
	}
	sort.Strings(out)
	return out
}
