//go:build linux

package ca

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// uninstallThumbprint takes one CA the agent added back out of the machine's trust stores
// (W7-LINUX L3): a next CA that was dropped or replaced, the previous pinned CA after a promotion
// (the callers in internal/app and internal/engine/trust decide when, exactly as on Windows). thumb
// is the SHA-1 thumbprint Uninstall computes. Only a CA the trust manifest lists is touched, and a
// file only while it still holds that exact certificate (SHA-256); anything else is left in place
// and said so. Signed-in users' NSS databases follow through the session helper (CurrentNSSOrder).
// It returned an error without removing anything (W7-LINUX P1a).
func uninstallThumbprint(thumb string) error {
	thumb = strings.ToLower(NormalizeThumbprint(thumb))
	if len(thumb) != 40 {
		return fmt.Errorf("not a SHA-1 thumbprint: %q", thumb)
	}
	if host.Euid() != 0 {
		return errors.New("changing the system trust store needs root: run it as root (sudo)")
	}
	trustMu.Lock()
	defer trustMu.Unlock()
	m, err := loadManifest()
	if err != nil {
		return fmt.Errorf("nothing removed: %w", err)
	}
	var e *manifestCA
	for _, x := range m.CAs {
		if x.SHA1 == thumb && x.RemovedAt == "" {
			e = x
		}
	}
	if e == nil {
		return fmt.Errorf("the CA %s was not added by this agent on this machine: left in place", thumb)
	}
	// Recorded first: from now on session helpers are ordered to take it out of users' NSS, and a
	// stop half way is finished by the next uninstall or by purge.
	e.RemovedAt = nowText()
	if err := m.save(); err != nil {
		return fmt.Errorf("nothing removed: the trust manifest cannot be written: %w", err)
	}
	var res TrustPurgeResult
	removeMachineCA(context.Background(), e, &res)
	if len(res.Failed) > 0 || len(res.Left) > 0 {
		return fmt.Errorf("CA %s not fully removed: %s", short(e.SHA256), strings.Join(append(res.Failed, res.Left...), "; "))
	}
	der := []byte(nil)
	if cs := certsIn([]byte(e.PEM)); len(cs) == 1 {
		der = cs[0].Raw
	}
	if still, where := systemHolds(der); der != nil && still {
		return fmt.Errorf("the agent's files for CA %s are gone, but the %s still holds it from a file the agent did not add: left in place",
			short(e.SHA256), where)
	}
	return nil
}

// removeMachineCA removes the agent's system anchor file and Firefox files for one CA (each only
// while it still holds that CA) and rebuilds the system bundle.
func removeMachineCA(ctx context.Context, e *manifestCA, res *TrustPurgeResult) {
	refresh := false
	if e.System != "" && removeOurFile(e.System, e.SHA256, res) {
		refresh = true
	}
	for _, f := range e.Firefox {
		removeFirefoxCA(e, f, res)
	}
	if cs := certsIn([]byte(e.PEM)); !refresh && len(cs) == 1 {
		// The agent's file is gone or holds something else now, but the bundle was built before
		// (a stop before the rebuild, or someone changed the file): rebuild so it matches the files.
		refresh, _ = systemHolds(cs[0].Raw)
	}
	if !refresh {
		return
	}
	store := detectSystemStore()
	if store == nil {
		res.Failed = append(res.Failed, "the system bundle could not be rebuilt: update-ca-certificates is gone")
		return
	}
	if err := store.Refresh(ctx); err != nil {
		res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", store.Name(), err))
	}
}
