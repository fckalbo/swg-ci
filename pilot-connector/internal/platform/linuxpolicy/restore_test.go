//go:build linux

package linuxpolicy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 N1 (parity row 10): the anti-bypass table survives a reboot, as the Windows
// Amastan-SWG-* rules do. nftables lives in memory, so ApplyFirewall keeps the exact script it
// loaded (root 0600 in the state folder, its SHA-256 in the ledger), and the boot unit
// amastan-agent-firewall.service (Before=network-pre.target) runs `amastan-agent firewall-restore`,
// which loads it again before the network is up and before the appliance has answered.
//
// The script is checked against the ledger's SHA-256 first: a script that was changed, is missing
// or cannot be read is never loaded. That is never silent: the status is kept until a heartbeat
// carrying it is accepted, its code goes in the report's refused list, and the proxy reads as not
// in place with the reason named, so the first report after the boot says proxy_ok=false.

func restoreScript(t *testing.T, h *linuxpolicy.Host) string {
	t.Helper()
	return filepath.Join(h.StateDir, linuxpolicy.RestoreScriptFile)
}

// reboot: nftables is empty after a reboot; the files and the ledger are still there.
func reboot(r *lt.Runner) { r.SetTable("") }

func TestFirewallRestoreAfterARebootLoadsTheTableTheAgentLoaded(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	want, script := r.Table(), r.LastScript()
	fi, err := os.Stat(restoreScript(t, h))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the loaded script must be kept root 0600 in the state folder: %v %v", fi, err)
	}
	if got, _ := os.ReadFile(restoreScript(t, h)); string(got) != script {
		t.Fatalf("the kept script is not the one loaded:\n%s\nloaded:\n%s", got, script)
	}

	reboot(r)
	res := h.RestoreFirewall(ctx)
	if !res.Restored || res.Code != "" {
		t.Fatalf("restore = %+v, want restored", res)
	}
	if r.Table() != want {
		t.Fatalf("the restored table is not the one the agent loaded:\n%s\nwant:\n%s", r.Table(), want)
	}
	if got := h.FirewallFingerprint(ctx); got == "" {
		t.Fatal("after a good restore the live table must read back as the agent's (fingerprint empty)")
	}
	if codes := h.FirewallRestoreCodes(); len(codes) != 0 {
		t.Fatalf("a good restore reports nothing, got %v", codes)
	}
}

func TestFirewallRestoreRefusesAScriptChangedOnDisk(t *testing.T) {
	h, r := lt.New(t)
	desktop(t, h.Root)
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	inPlace(t, h)
	// Someone opens the web: the drop rules are taken out of the kept script.
	raw, _ := os.ReadFile(restoreScript(t, h))
	tampered := strings.ReplaceAll(string(raw), " drop", " accept")
	if err := os.WriteFile(restoreScript(t, h), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	reboot(r)
	loads := len(r.CallsTo("nft -f -"))

	res := h.RestoreFirewall(ctx)
	if res.Restored || res.Code != "firewall:restore_hash_mismatch" {
		t.Fatalf("restore = %+v, want refused as firewall:restore_hash_mismatch", res)
	}
	if got := len(r.CallsTo("nft -f -")); got != loads {
		t.Fatalf("a script whose hash does not match was loaded (%d loads)", got-loads)
	}
	if r.Table() != "" {
		t.Fatalf("nothing may be loaded from a changed script, live table:\n%s", r.Table())
	}
	visible(t, h, "firewall:restore_hash_mismatch")
}

func TestFirewallRestoreReportsAMissingOrUnreadableScript(t *testing.T) {
	for name, c := range map[string]struct {
		code   string
		break_ func(t *testing.T, path string)
	}{
		"missing": {"firewall:restore_missing", func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
		"unreadable": {"firewall:restore_unreadable", func(t *testing.T, path string) {
			// A folder in its place: no reader gets a script out of it, root or not.
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			h, r := lt.New(t)
			desktop(t, h.Root)
			if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
				t.Fatal(err)
			}
			if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
				t.Fatal(err)
			}
			c.break_(t, restoreScript(t, h))
			reboot(r)
			loads := len(r.CallsTo("nft -f -"))
			res := h.RestoreFirewall(ctx)
			if res.Restored || res.Code != c.code {
				t.Fatalf("restore = %+v, want %s", res, c.code)
			}
			if got := len(r.CallsTo("nft -f -")); got != loads {
				t.Fatalf("nothing may be loaded (%d loads)", got-loads)
			}
			visible(t, h, c.code)
		})
	}
}

func TestFirewallRestoreThatNftRefusesIsReported(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	reboot(r)
	r.Fail["nft -f -"] = errors.New("Error: Could not process rule")
	res := h.RestoreFirewall(ctx)
	if res.Restored || res.Code != "firewall:restore_failed" || !strings.Contains(res.Reason, "Could not process rule") {
		t.Fatalf("restore = %+v, want firewall:restore_failed naming nft's error", res)
	}
	if codes := h.FirewallRestoreCodes(); len(codes) != 1 || codes[0] != "firewall:restore_failed" {
		t.Fatalf("codes = %v", codes)
	}
}

func TestFirewallRestoreWithNoTableEverLoadedDoesNothing(t *testing.T) {
	h, r := lt.New(t)
	res := h.RestoreFirewall(ctx)
	if res.Restored || res.Code != "" {
		t.Fatalf("restore = %+v: nothing was ever loaded, so there is nothing to restore and nothing to report", res)
	}
	if len(r.Calls) != 0 {
		t.Fatalf("nothing to restore runs nothing: %v", r.Calls)
	}
	if codes := h.FirewallRestoreCodes(); len(codes) != 0 {
		t.Fatalf("codes = %v", codes)
	}
}

func TestFirewallDisabledTakesTheKeptScriptAway(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	off := firewallOrder()
	off.Firewall.Enabled = false
	if err := h.ApplyFirewall(ctx, off); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(restoreScript(t, h)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a disabled firewall keeps no script to load at boot: %v", err)
	}
	reboot(r)
	if res := h.RestoreFirewall(ctx); res.Restored || res.Code != "" || r.Table() != "" {
		t.Fatalf("after the firewall was disabled the boot restore must load nothing: %+v\n%s", res, r.Table())
	}
}

func TestUninstallTakesTheKeptScriptAndTheRestoreStatusAway(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restoreScript(t, h), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	reboot(r)
	_ = h.RestoreFirewall(ctx) // leaves a failure status behind
	if _, err := h.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{linuxpolicy.RestoreScriptFile, linuxpolicy.RestoreStatusFile} {
		if _, err := os.Stat(filepath.Join(h.StateDir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("uninstall must take %s away: %v", f, err)
		}
	}
	if codes := h.FirewallRestoreCodes(); len(codes) != 0 {
		t.Errorf("after uninstall nothing is reported: %v", codes)
	}
}

// The kept script's SHA-256 is the one recorded in the ledger at load (not a hash of whatever is
// on disk), so the check means something.
func TestFirewallLedgerRecordsTheHashOfTheLoadedScript(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(h.StateDir, linuxpolicy.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	var ledger struct {
		Applied map[string]json.RawMessage `json:"applied"`
	}
	if err := json.Unmarshal(raw, &ledger); err != nil {
		t.Fatal(err)
	}
	var fw struct {
		ScriptSHA256 string `json:"script_sha256"`
	}
	if err := json.Unmarshal(ledger.Applied["firewall"], &fw); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(r.LastScript()))
	if fw.ScriptSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("ledger script_sha256 = %q, want the SHA-256 of the loaded script", fw.ScriptSHA256)
	}
}

// visible: a refused restore is reported (code), shows in the proxy read-back with its reason,
// and stays until a heartbeat carrying it was accepted.
func visible(t *testing.T, h *linuxpolicy.Host, code string) {
	t.Helper()
	codes := h.FirewallRestoreCodes()
	if len(codes) != 1 || codes[0] != code {
		t.Fatalf("refused codes = %v, want [%s]", codes, code)
	}
	ok, why := h.ProxyInPlace(ctx)
	if ok {
		t.Fatal("after a refused restore the proxy must not read back in place (proxy_ok=false in the first report)")
	}
	if !strings.Contains(strings.Join(why, "; "), code) {
		t.Fatalf("the read-back must name the restore failure %s: %v", code, why)
	}
	// Still there on the next read: only an accepted heartbeat clears it.
	if again := h.FirewallRestoreCodes(); len(again) != 1 {
		t.Fatalf("the status must stay until reported, got %v", again)
	}
	h.FirewallRestoreReported()
	if again := h.FirewallRestoreCodes(); len(again) != 0 {
		t.Fatalf("after the report was accepted the status is cleared, got %v", again)
	}
	if ok, why := h.ProxyInPlace(ctx); !ok && strings.Contains(strings.Join(why, "; "), code) {
		t.Fatalf("once reported, the restore failure no longer holds the proxy down: %v", why)
	}
}

// Upgrade from an agent that kept no script: the table it loaded reads as not the agent's once, so
// the service loads it again and the script is kept from then on (no false restore_missing at the
// next boot after the first tick).
func TestFirewallLoadedByAnOlderAgentIsLoadedOnceMoreToKeepItsScript(t *testing.T) {
	h, _ := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(h.StateDir, linuxpolicy.ManifestFile)
	raw, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc["applied"].(map[string]any)["firewall"].(map[string]any), "script_sha256")
	old, _ := json.Marshal(doc)
	if err := os.WriteFile(ledger, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(restoreScript(t, h)); err != nil {
		t.Fatal(err)
	}
	if fp := h.FirewallFingerprint(ctx); fp != "" {
		t.Fatalf("a table with no kept script must read as drift once, got fingerprint %q", fp)
	}
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(restoreScript(t, h)); err != nil {
		t.Fatalf("the script is kept after the load: %v", err)
	}
	if fp := h.FirewallFingerprint(ctx); fp == "" {
		t.Fatal("after the load the table reads as the agent's again")
	}
}
