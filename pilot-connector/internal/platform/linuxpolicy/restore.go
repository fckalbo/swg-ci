//go:build linux

package linuxpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"
)

// W7-LINUX L2 N1 (parity row 10): the anti-bypass table after a reboot. The Windows Amastan-SWG-*
// rules persist; nftables lives in memory, and the service has no desired state until the
// appliance answers. So ApplyFirewall keeps the exact script it loaded (RestoreScriptFile, root
// 0600, its SHA-256 in the ledger), and the boot unit amastan-agent-firewall.service
// (Before=network-pre.target) runs `amastan-agent firewall-restore`, which calls RestoreFirewall.
//
// The script is loaded only when it hashes to what the ledger recorded at load. A script that was
// changed, is missing or cannot be read, or that nft refuses, loads nothing, and that is never
// silent: the reason is kept (RestoreStatusFile) and logged; the service puts its code in the
// report's refused list (FirewallRestoreCodes) and the proxy reads as not in place, naming it, so
// the first report after the boot says proxy_ok=false; it is cleared once a heartbeat carrying it
// was accepted (FirewallRestoreReported).

const (
	// RestoreScriptFile is the script the agent last loaded, in the state folder.
	RestoreScriptFile = "firewall-restore.nft"
	// RestoreStatusFile holds the reason of the last refused boot restore, until reported.
	RestoreStatusFile = "firewall-restore-status.json"
)

// The refused-list codes of a boot restore that loaded nothing.
const (
	codeRestoreHashMismatch = "firewall:restore_hash_mismatch"
	codeRestoreMissing      = "firewall:restore_missing"
	codeRestoreUnreadable   = "firewall:restore_unreadable"
	codeRestoreFailed       = "firewall:restore_failed"
)

// RestoreResult is what the boot restore did: Restored, or Code and Reason when it loaded nothing
// for a reason that is reported. Neither (zero value): no table was ever loaded, nothing to do.
type RestoreResult struct {
	Restored bool
	Code     string
	Reason   string
}

type restoreStatus struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// RestoreFirewall loads the table the agent last loaded, after checking the kept script against
// the ledger's hash.
func (h *Host) RestoreFirewall(ctx context.Context) RestoreResult {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		return h.restoreRefused(codeRestoreUnreadable, "the policy ledger cannot be read: "+err.Error())
	}
	var rec firewallRecord
	if !m.applied("firewall", &rec) {
		return RestoreResult{}
	}
	if rec.ScriptSHA256 == "" {
		return h.restoreRefused(codeRestoreMissing, "the ledger names no kept script (the table was loaded by an older agent; the service loads it again)")
	}
	if err := h.needRoot(); err != nil {
		return h.restoreRefused(codeRestoreFailed, err.Error())
	}
	if !h.Run.Has("nft") {
		return h.restoreRefused(codeRestoreFailed, "nft (nftables) is not installed")
	}
	raw, err := os.ReadFile(filepath.Join(h.stateDir(), RestoreScriptFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return h.restoreRefused(codeRestoreMissing, "the kept script "+RestoreScriptFile+" is missing")
	case err != nil:
		return h.restoreRefused(codeRestoreUnreadable, "the kept script cannot be read: "+err.Error())
	}
	if sum(raw) != rec.ScriptSHA256 {
		return h.restoreRefused(codeRestoreHashMismatch, "the kept script is not the one the agent loaded (SHA-256 differs from the ledger); nothing was loaded")
	}
	if _, err := h.Run.Run(ctx, raw, "nft", "-f", "-"); err != nil {
		return h.restoreRefused(codeRestoreFailed, "nft refused the kept script: "+err.Error())
	}
	return RestoreResult{Restored: true}
}

func (h *Host) restoreRefused(code, reason string) RestoreResult {
	log.Printf("swg-agent firewall restore refused (%s): %s", code, reason)
	raw, _ := json.Marshal(restoreStatus{Code: code, Reason: reason, At: h.now().UTC().Format(time.RFC3339)})
	if err := h.writePrivate(RestoreStatusFile, raw); err != nil {
		// The unit still fails and the journal has the reason; the report cannot carry it.
		log.Printf("swg-agent firewall restore: cannot keep the reason for the report: %v", err)
	}
	return RestoreResult{Code: code, Reason: reason}
}

// restoreFailure is the kept reason of a refused boot restore, if any. Caller holds mu.
func (h *Host) restoreFailure() (restoreStatus, bool) {
	raw, err := os.ReadFile(filepath.Join(h.stateDir(), RestoreStatusFile))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return restoreStatus{Code: codeRestoreUnreadable, Reason: "the restore status cannot be read: " + err.Error()}, true
		}
		return restoreStatus{}, false
	}
	var st restoreStatus
	if json.Unmarshal(raw, &st) != nil || st.Code == "" {
		return restoreStatus{Code: codeRestoreUnreadable, Reason: "the restore status is not readable"}, true
	}
	return st, true
}

// FirewallRestoreCodes is the refused-list code of a boot restore that loaded nothing, until a
// heartbeat carrying it was accepted.
func (h *Host) FirewallRestoreCodes() []string {
	mu.Lock()
	defer mu.Unlock()
	if st, ok := h.restoreFailure(); ok {
		return []string{st.Code}
	}
	return nil
}

// FirewallRestoreReported clears the kept reason: the appliance accepted a heartbeat carrying it.
func (h *Host) FirewallRestoreReported() {
	mu.Lock()
	defer mu.Unlock()
	if err := os.Remove(filepath.Join(h.stateDir(), RestoreStatusFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("swg-agent firewall restore: %v", err)
	}
}

// forgetRestoreScript takes the kept script away (firewall disabled, uninstall). Caller holds mu.
func (h *Host) forgetRestoreScript() error {
	err := os.Remove(filepath.Join(h.stateDir(), RestoreScriptFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
