package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/datadisk"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func runLiveVerb(verb string, args []string) error {
	switch verb {
	case priv.VerbSetHostname:
		return liveSetHostname(args[0])
	case priv.VerbSetTimezone:
		return liveSetTimezone(args[0])
	case priv.VerbSetNTP:
		return liveSetNTP(args)
	case priv.VerbRuntimeSet:
		return liveRuntimeSet(args[0])
	case priv.VerbUserEnsure:
		return liveUserEnsure(args[0])
	case priv.VerbNetplanWrite:
		return liveNetplanWrite(args[0])
	case priv.VerbNetplanApply:
		return liveNetplanApply(args[0])
	case priv.VerbNetplanRollback:
		return liveNetplanRollback(args[0])
	case priv.VerbProbeGateway:
		return liveProbeGateway(args[0])
	case priv.VerbApplyRollback:
		return liveApplyRollback()
	case priv.VerbStackDotenvInstall:
		if len(args) != 1 {
			return fmt.Errorf("stack-dotenv-install needs staging path")
		}
		return liveStackDotenvInstall(args[0])
	case priv.VerbStackDotenvMergeMissing:
		if len(args) != 0 {
			return fmt.Errorf("stack-dotenv-merge-missing takes no arguments")
		}
		return liveStackDotenvMergeMissing()
	case priv.VerbGoblinRenderEnv:
		return liveGoblinRenderEnv()
	case priv.VerbGoblinInstallFirewall:
		return liveGoblinInstallFirewall()
	case priv.VerbConsolePasswordInstall:
		return liveConsolePasswordInstall(args[0])
	case priv.VerbAdminNameSet:
		if len(args) != 1 {
			return fmt.Errorf("admin-name-set needs one argument")
		}
		return liveAdminNameSet(args[0])
	case priv.VerbStackRestart:
		if len(args) != 0 {
			return fmt.Errorf("stack-restart takes no arguments")
		}
		return liveStackRestart()
	case priv.VerbSetupFinish:
		if len(args) != 0 {
			return fmt.Errorf("setup-finish takes no arguments")
		}
		return liveSetupFinish()
	case priv.VerbHostFirewallApply:
		if len(args) != 0 {
			return fmt.Errorf("host-firewall-apply takes no arguments")
		}
		return liveHostFirewallApply()
	case priv.VerbGrubPasswordInstall:
		return liveGrubPasswordInstall(args[0])
	case priv.VerbChangeMgmtAddress:
		if len(args) != 1 {
			return fmt.Errorf("change-mgmt-address needs one IPv4 CIDR")
		}
		return liveChangePlaneAddress("mgmt", args[0])
	case priv.VerbChangeDataAddress:
		if len(args) != 1 {
			return fmt.Errorf("change-data-address needs one IPv4 CIDR")
		}
		return liveChangePlaneAddress("data", args[0])
	case priv.VerbGrowRoot:
		if len(args) != 0 {
			return fmt.Errorf("grow-root takes no arguments")
		}
		return liveGrowRoot()
	case priv.VerbDataDiskEnrol:
		if len(args) != 1 {
			return fmt.Errorf("data-disk-enrol needs one /dev/… path")
		}
		return liveDataDiskEnrol(args[0])
	case priv.VerbUpdateStage, priv.VerbUpdateApply, priv.VerbUpdateRollback, priv.VerbUpdateBootRecover:
		return runUpdateVerb(verb, args)
	case priv.VerbMetricsPush:
		if len(args) != 1 {
			return fmt.Errorf("metrics-push needs start, reload or stop")
		}
		return liveMetricsPush(args[0])
	case priv.VerbOwnMonitoring:
		if len(args) != 1 {
			return fmt.Errorf("own-monitoring needs on or off")
		}
		return liveOwnMonitoring(args[0], os.Stdout)
	case priv.VerbKeycloakBrokerApply, priv.VerbKeycloakBrokerTest:
		if len(args) != 1 {
			return fmt.Errorf("%s needs one staged request file", verb)
		}
		return liveKeycloakBroker(verb, args[0])
	default:
		return fmt.Errorf("live verb %s not implemented", verb)
	}
}

func growLaterScriptPath() string {
	// W9-SEC1 R3: a test script only under the disposable-VM marker; otherwise the installed one.
	candidates := []string{
		"/usr/lib/amastan/amastan-grow-later",
		"/usr/local/lib/amastan/amastan-grow-later",
	}
	installed := candidates[0]
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			installed = c
			break
		}
	}
	return diskencrypt.ResolveTestPath("AMASTAN_GROW_LATER_SCRIPT", installed, "amastan-priv")
}

func liveGrowRoot() error {
	script := growLaterScriptPath()
	cmd := exec.Command(script)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("grow-root: %w", err)
	}
	return nil
}

func dataDiskEnrolScriptPath() string {
	// W9-SEC1 R3: a test script only under the disposable-VM marker; otherwise the installed one.
	candidates := []string{
		"/usr/lib/amastan/amastan-data-disk-enrol",
		"/usr/local/lib/amastan/amastan-data-disk-enrol",
	}
	installed := candidates[0]
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			installed = c
			break
		}
	}
	return diskencrypt.ResolveTestPath("AMASTAN_DATA_DISK_ENROL_SCRIPT", installed, "amastan-priv")
}

func liveDataDiskEnrol(dev string) error {
	cand, err := datadisk.ValidateCandidateInfo(dev, datadisk.DefaultProbe())
	if err != nil {
		return fmt.Errorf("data-disk-enrol: %w", err)
	}
	root := priv.LiveRoot()
	approval := datadisk.ApprovalPath(root)
	keyPath := datadisk.ApprovalKeyPath(root)
	if root == "/" {
		approval = datadisk.ApprovalPath("")
		keyPath = datadisk.ApprovalKeyPath("")
	}
	if err := datadisk.WriteApproval(approval, keyPath, cand, time.Now()); err != nil {
		return fmt.Errorf("data-disk-enrol: approval stamp: %w", err)
	}
	script := dataDiskEnrolScriptPath()
	cmd := exec.Command(script, cand.Path)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		_ = datadisk.ConsumeApproval(approval)
		return fmt.Errorf("data-disk-enrol: %w", err)
	}
	return nil
}

func snapshotBefore(logicalPath string) error {
	return priv.SnapshotFileManifested(logicalPath)
}

func liveSetHostname(name string) error {
	if priv.LiveRoot() == "/" {
		if old, err := priv.ReadLiveHostname(); err == nil {
			_ = priv.SnapshotLive(priv.SnapKindHostname, old)
		}
	}
	logical := "/etc/hostname"
	if err := priv.MkdirAllRoot("/etc", 0o755); err != nil {
		return err
	}
	path := priv.PathInRoot(logical)
	if host, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(host)) == name {
		return nil
	}
	if priv.LiveRoot() != "/" {
		return os.WriteFile(path, []byte(name+"\n"), 0o644)
	}
	cmd := priv.Command(priv.BinHostnamectl, "set-hostname", "--static", name)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("hostnamectl: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func liveSetTimezone(tz string) error {
	if priv.LiveRoot() == "/" {
		if old, err := priv.ReadLiveTimezone(); err == nil {
			_ = priv.SnapshotLive(priv.SnapKindTimezone, old)
		}
	}
	logical := "/etc/timezone"
	if priv.LiveRoot() != "/" {
		return os.WriteFile(priv.PathInRoot(logical), []byte(tz+"\n"), 0o644)
	}
	cmd := priv.Command(priv.BinTimedatectl, "set-timezone", tz)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("timedatectl: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// liveSetNTP writes the NTP servers for chrony, the time daemon the image ships
// (chrony replaces systemd-timesyncd on Ubuntu 24.04; both provide time-daemon).
// Ubuntu's chrony.conf reads /etc/chrony/sources.d/*.sources.
func liveSetNTP(hosts []string) error {
	var body strings.Builder
	body.WriteString("# Written by amastan setup.\n")
	for _, h := range hosts {
		body.WriteString("server " + h + " iburst\n")
	}
	logical := priv.ChronySourcesPath
	if err := priv.MkdirAllRoot("/etc/chrony/sources.d", 0o755); err != nil {
		return err
	}
	_ = snapshotBefore(logical)
	if err := os.WriteFile(priv.PathInRoot(logical), []byte(body.String()), 0o644); err != nil {
		return err
	}
	if priv.LiveRoot() != "/" {
		return nil
	}
	return reloadChrony()
}

// reloadChrony applies sources.d without a network round trip (works offline).
func reloadChrony() error {
	if out, err := priv.Command(priv.BinChronyc, "reload", "sources").CombinedOutput(); err == nil {
		return nil
	} else if rerr := priv.Command(priv.BinSystemctl, "restart", "chrony").Run(); rerr != nil {
		return fmt.Errorf("chronyc reload sources: %w: %s; systemctl restart chrony: %v", err, bytes.TrimSpace(out), rerr)
	}
	return nil
}

// syncSSOEnabledToDotenv keeps /opt/amastan/.env aligned with runtime.env for the
// sidecar (env_file) and compose interpolation of SWG_SSO_ENABLED. Atomic, with the
// previous file kept as .env.prev; a missing .env is an error (stackenv.SetSSOEnabledInDotenv).
func syncSSOEnabledToDotenv(value string) error {
	return stackenv.SetSSOEnabledInDotenv(value)
}

func liveRuntimeSet(kv string) error {
	k, v, _ := strings.Cut(kv, "=")
	undo, changed, err := writeRuntimeKey(k, v)
	if err != nil {
		return err
	}
	// F-141: even when runtime.env already holds the value, rewrite .env when it differs
	// (one log line). Today SWG_SSO_ENABLED is the key compose and sidecars read from .env.
	if k == "SWG_SSO_ENABLED" {
		before, _ := os.ReadFile(stackenv.DotEnvPath())
		if err := syncSSOEnabledToDotenv(v); err != nil {
			if changed {
				undo()
			}
			return err
		}
		after, _ := os.ReadFile(stackenv.DotEnvPath())
		if !changed && !bytes.Equal(before, after) {
			fmt.Fprintf(os.Stderr, "amastan-priv: healed .env %s to match runtime.env\n", k)
		}
	}
	if !changed {
		return nil
	}
	if _, firewallKey := firewallRuntimeKeys[k]; !firewallKey {
		return nil
	}
	// W1-D review P2-2: after Setup an address change over the SSH gate re-applies the host
	// firewall in the same operation. If that fails, or would close the management plane
	// (re-review N1), the change is undone and reported; the rules that were loaded stay.
	if err := reapplyHostFirewallAfterChange("runtime-set " + k); err != nil {
		undo()
		return fmt.Errorf("%w; %s not changed", err, k)
	}
	return nil
}

// writeRuntimeKey sets one key in /etc/amastan/runtime.env. It returns a function that puts
// the previous file back, and whether anything changed.
func writeRuntimeKey(k, v string) (undo func(), changed bool, err error) {
	undo = func() {}
	logical := "/etc/amastan/runtime.env"
	if err := priv.MkdirAllRoot("/etc/amastan", 0o750); err != nil {
		return undo, false, err
	}
	_ = snapshotBefore(logical)
	path := priv.RuntimeEnvPath()
	previous, prevErr := os.ReadFile(path)
	lines := map[string]string{}
	if prevErr == nil {
		for _, line := range strings.Split(string(previous), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			lk, lv, ok := strings.Cut(line, "=")
			if ok {
				lines[lk] = stackenv.UnquoteDotenvValue(lv)
			}
		}
	}
	if lines[k] == v {
		return undo, false, nil
	}
	lines[k] = v
	var buf strings.Builder
	keys := make([]string, 0, len(lines))
	for key := range lines {
		keys = append(keys, key)
	}
	sortStrings(keys)
	for _, key := range keys {
		// runtime.env is sourced by bash (amastan-stack-up, set -e) and read by
		// systemd EnvironmentFile=: single-quote every value so SWG_COMPOSE_CMD
		// (spaces) is one word. FormatDotenvValue refuses ' and newlines.
		enc, err := stackenv.FormatDotenvValue(lines[key])
		if err != nil {
			return undo, false, fmt.Errorf("runtime-set %s: %w", key, err)
		}
		buf.WriteString(key)
		buf.WriteByte('=')
		buf.WriteString(enc)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(buf.String()), 0o600); err != nil {
		return undo, false, err
	}
	undo = func() {
		if prevErr == nil {
			_ = os.WriteFile(path, previous, 0o600)
		} else {
			_ = os.Remove(path)
		}
	}
	return undo, true, nil
}

// Runtime keys the host firewall is built from.
var firewallRuntimeKeys = map[string]struct{}{"SWG_MGMT_IP": {}, "SWG_DATA_IP": {}, "ADMIN_UI_SCHEME": {}}

func sortStrings(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

func liveUserEnsure(user string) error {
	if priv.LiveRoot() != "/" {
		return nil
	}
	if err := priv.Command(priv.BinID, "-u", user).Run(); err == nil {
		return nil
	}
	cmd := priv.Command(priv.BinUseradd, "-m", "-s", "/bin/bash", user)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("useradd: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func liveNetplanWrite(dest string) error {
	src := priv.NetplanDesiredPath()
	body, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("netplan desired: %w", err)
	}
	if shouldRunNetplanCLI() {
		if blob, err := priv.CaptureNetworkSnapshot(); err == nil {
			_ = priv.SnapshotLiveBlob(priv.SnapKindNetwork, blob)
		}
	}
	if err := snapshotBefore(dest); err != nil && !os.IsNotExist(err) {
		return err
	}
	target := priv.PathInRoot(dest)
	if err := priv.MkdirAllRoot("/etc/netplan", 0o755); err != nil {
		return err
	}
	if existing, err := os.ReadFile(target); err == nil && bytes.Equal(existing, body) {
		return nil
	}
	if err := os.WriteFile(target, body, 0o600); err != nil {
		return err
	}
	if shouldRunNetplanCLI() {
		cmd := priv.Command(priv.ResolveNetplanBin(), "generate")
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = priv.RestoreSnapshotManifested(dest)
			return fmt.Errorf("netplan generate: %w: %s", err, bytes.TrimSpace(out))
		}
	}
	return nil
}

func shouldRunNetplanCLI() bool {
	if priv.LiveRoot() == "/" {
		return true
	}
	_, ok := diskencrypt.ResolveTestEnv("AMASTAN_NETPLAN_BIN")
	return ok
}

func readProbeStaging() (gw, mgmt, nic, dns string) {
	if b, err := os.ReadFile(priv.ProbeGatewayPath()); err == nil {
		gw = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(priv.ProbeMgmtPath()); err == nil {
		mgmt = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(priv.ProbeNICPath()); err == nil {
		nic = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(priv.ProbeDNSPath()); err == nil {
		dns = strings.TrimSpace(string(b))
	}
	return gw, mgmt, nic, dns
}

func liveNetplanApply(dest string) error {
	if !shouldRunNetplanCLI() {
		return nil
	}
	gw, mgmt, nic, dns := readProbeStaging()
	if gw == "" {
		return errors.New("netplan apply: missing probe-gateway staging file")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 130*time.Second)
	defer cancel()

	cmd := priv.CommandContext(ctx, priv.ResolveNetplanBin(), "try", "--timeout", "90")
	// netplan try polls stdin once per timeout second. On /dev/null every poll
	// returns EOF at once, so the whole timeout elapses in microseconds and the
	// change is reverted before we can confirm it. An open pipe with nothing
	// written to it makes each poll wait its full second (what netplan-dbus does).
	tryStdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("netplan try stdin: %w", err)
	}
	defer tryStdin.Close()

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("netplan try start: %w", err)
	}

	if err := priv.WaitNetplanTryApplied(nic, mgmt); err != nil {
		priv.AppendPrivAudit("netplan try reverted")
		_ = signalNetplanTry(cmd.Process, syscall.SIGINT)
		_, _ = cmd.Process.Wait()
		_ = liveApplyRollback()
		return err
	}

	probeMarker, _ := diskencrypt.ResolveTestEnv("AMASTAN_PROBE_MARKER")
	probeErr := runProbesWithAudit(gw, mgmt, nic, dns)
	if probeMarker != "" && probeErr == nil {
		_ = os.WriteFile(probeMarker, []byte("done\n"), 0o644)
	}
	if probeErr != nil {
		priv.AppendPrivAudit("netplan try reverted")
		_ = signalNetplanTry(cmd.Process, syscall.SIGINT)
		_, _ = cmd.Process.Wait()
		_ = liveApplyRollback()
		return fmt.Errorf("netplan try aborted (probe failed): %w", probeErr)
	}

	// W1-D review P2-2 / re-review N1: after Setup, the firewall follows the management address
	// being applied in this step (runtime.env gets it first), loaded while netplan try still
	// waits. If that fails or would close the management plane, reject the try (the network
	// change is reverted), put runtime.env back and report it.
	undoEnv, err := followManagementAddress(mgmt)
	if err == nil {
		err = reapplyHostFirewallAfterChange("netplan-apply")
	}
	if err != nil {
		undoEnv()
		priv.AppendPrivAudit("netplan try reverted (host firewall)")
		_ = signalNetplanTry(cmd.Process, syscall.SIGINT)
		_, _ = cmd.Process.Wait()
		_ = liveApplyRollback()
		return fmt.Errorf("netplan try aborted: %w", err)
	}

	if err := signalNetplanTry(cmd.Process, syscall.SIGUSR1); err != nil {
		priv.AppendPrivAudit("netplan try reverted")
		_ = liveApplyRollback()
		return fmt.Errorf("netplan try confirm: %w", err)
	}

	if waitErr := cmd.Wait(); waitErr != nil {
		priv.AppendPrivAudit("netplan try reverted")
		_ = liveApplyRollback()
		return fmt.Errorf("netplan try exit: %w", waitErr)
	}
	priv.AppendPrivAudit("netplan try accepted")
	return nil
}

func signalNetplanTry(proc *os.Process, sig syscall.Signal) error {
	if proc == nil {
		return errors.New("no process")
	}
	return proc.Signal(sig)
}

func runProbesWithAudit(gw, mgmt, nic, dns string) error {
	line, err := priv.ProbeGatewayAuditLine(gw, nic, dns)
	priv.AppendPrivAudit(line)
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	if mgmt != "" {
		line, err = priv.ProbeManagementAuditLine(mgmt, nic)
		priv.AppendPrivAudit(line)
		if err != nil {
			return fmt.Errorf("management address: %w", err)
		}
	}
	return nil
}

func runProbes(gw, mgmt, nic, dns string) error {
	return runProbesWithAudit(gw, mgmt, nic, dns)
}

func liveNetplanRollback(dest string) error {
	return liveApplyRollback()
}

func liveProbeGateway(gw string) error {
	_, mgmt, nic, dns := readProbeStaging()
	if mgmt == "" {
		return priv.ProbeGatewayReachable(gw, nic, dns)
	}
	return runProbes(gw, mgmt, nic, dns)
}

// liveStackRestart runs exactly `systemctl restart amastan-stack` (no arguments from the caller).
// Under a test live root it uses testStackRestarter instead of systemctl.
func liveStackRestart() error {
	if priv.LiveRoot() != "/" {
		if testStackRestarter != nil {
			return testStackRestarter()
		}
		return nil
	}
	priv.ResetFailedBeforeDeliberateStackRestart()
	out, err := priv.Command(priv.BinSystemctl, "restart", "amastan-stack").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart amastan-stack: %w: %s%s", err, bytes.TrimSpace(out), stackJournalTail())
	}
	return nil
}

// hostFirewallScript is the image's host firewall, shipped under the install root
// (packaging/ is in packaging/image/amastan-source-paths.txt).
const hostFirewallScript = "packaging/host/firewall/amastan-host-firewall.sh"

// testHostFirewall replaces the script under a test live root: (script, args) -> (exit code, output).
var testHostFirewall func(script string, args []string) (int, string)

// Script exit codes (amastan-host-firewall.sh): 0 loaded, every plane open; 3 loaded, a plane
// waits for its address or link (closed until the check timer opens it); 2 baseline only, the
// runtime env is invalid; 1 nothing loaded, the previous rules stay.
const (
	hostFirewallOK      = 0
	hostFirewallWaiting = 3
	// 4: --keep-mgmt-open refused a result that would close an open management plane.
	hostFirewallMgmtGuard = 4
)

// hostFirewallWait: seconds apply waits for a late plane address before loading what it can.
const hostFirewallWait = "15"

func runHostFirewall(args []string) (int, string, error) {
	script := filepath.Join(stackenv.InstallRoot(), hostFirewallScript)
	if priv.LiveRoot() != "/" {
		if testHostFirewall != nil {
			code, out := testHostFirewall(script, args)
			return code, out, nil
		}
		return hostFirewallOK, "", nil
	}
	if _, err := os.Stat(script); err != nil {
		return -1, "", fmt.Errorf("host firewall script missing: %w", err)
	}
	out, err := priv.Command("/usr/bin/bash", append([]string{script}, args...)...).CombinedOutput()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return hostFirewallOK, string(bytes.TrimSpace(out)), nil
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), string(bytes.TrimSpace(out)), nil
	default:
		return -1, string(bytes.TrimSpace(out)), err
	}
}

// applyHostFirewall loads the rules; a waiting plane is reported, not an error.
func applyHostFirewall(extra ...string) error {
	code, out, err := runHostFirewall(append([]string{"apply", "--wait", hostFirewallWait}, extra...))
	if err != nil {
		return fmt.Errorf("host firewall: %w", err)
	}
	switch code {
	case hostFirewallOK:
		return nil
	case hostFirewallWaiting:
		if out != "" {
			fmt.Fprintln(os.Stdout, out)
		}
		priv.AppendPrivAudit("host firewall loaded; a plane is waiting for its address")
		return nil
	case hostFirewallMgmtGuard:
		return fmt.Errorf("refused: the change would close the management plane (%s). Change the management address from the support menu (change-mgmt-address), or fix the link first", out)
	default:
		return fmt.Errorf("host firewall (exit %d): %s", code, out)
	}
}

// liveHostFirewallApply runs `amastan-host-firewall.sh apply --wait 15`: it reads SWG_MGMT_IP and
// SWG_DATA_IP from /etc/amastan/runtime.env, tests the rule set with iptables-restore --test and
// only then loads it, so a failure keeps the previous rules (F-004).
func liveHostFirewallApply() error {
	return applyHostFirewall()
}

// followManagementAddress records the management address netplan-apply is applying (probe
// staging) in runtime.env after Setup, so the host firewall is rendered from it.
func followManagementAddress(mgmt string) (undo func(), err error) {
	undo = func() {}
	mgmt = strings.TrimSpace(mgmt)
	if !priv.SetupDonePresent() || mgmt == "" {
		return undo, nil
	}
	if err := priv.ValidateRuntimeValue("SWG_MGMT_IP", mgmt); err != nil {
		return undo, fmt.Errorf("management address being applied: %w", err)
	}
	undo, _, err = writeRuntimeKey("SWG_MGMT_IP", mgmt)
	return undo, err
}

// reapplyHostFirewallAfterChange re-applies after Setup only: during Setup, FullApply calls
// host-firewall-apply itself once runtime.env holds both addresses. These paths (SSH gate,
// Admin UI) must never move the management plane from open to waiting (re-review N1).
func reapplyHostFirewallAfterChange(what string) error {
	if !priv.SetupDonePresent() {
		return nil
	}
	if err := applyHostFirewall("--keep-mgmt-open"); err != nil {
		return fmt.Errorf("host firewall re-apply after %s failed, previous rules kept: %w", what, err)
	}
	return nil
}

// GRUB boot-menu lock (CTO ruling Q4). The image ships /etc/grub.d/01_amastan_users with a
// random hash (scripts/productization/install-host-branding.sh writes the same body); Setup
// replaces it with a PBKDF2 hash of the console password the customer chose.
const (
	grubUsersScript = "/etc/grub.d/01_amastan_users"
	grubLinuxScript = "/etc/grub.d/10_linux"
	binUpdateGrub   = "/usr/sbin/update-grub"
)

var grubHashRe = regexp.MustCompile(`^grub\.pbkdf2\.sha512\.[0-9]{4,7}\.[0-9A-F]{64,256}\.[0-9A-F]{64,256}$`)
var grubUnrestrictedRe = regexp.MustCompile(`(?m)^CLASS="[^"]*--unrestricted`)

// testUpdateGrub replaces update-grub under a test live root.
var testUpdateGrub func() error

func grubUsersBody(hash string) string {
	return "#!/bin/sh\n" +
		"# Amastan boot-menu lock (install-host-branding.sh, amastan-priv grub-password-install).\n" +
		"# Mode 0700: the hash stays root-only. Normal entries are --unrestricted (10_linux).\n" +
		"# The superuser is set only while 10_linux keeps --unrestricted: a grub update that drops it\n" +
		"# must never make an unattended boot stop at the password prompt (W1-D re-review NR-1).\n" +
		"linux=${AMASTAN_GRUB_LINUX:-/etc/grub.d/10_linux}\n" +
		"if grep -qE '^CLASS=\"[^\"]*--unrestricted' \"$linux\" 2>/dev/null; then\n" +
		"cat <<'AMASTAN_GRUB_USERS'\n" +
		"set superusers=\"amastan\"\n" +
		"password_pbkdf2 amastan " + hash + "\n" +
		"AMASTAN_GRUB_USERS\n" +
		"else\n" +
		"msg=\"WARNING: amastan boot-menu lock suspended: $linux lost --unrestricted (grub update?); the menu is editable until install-host-branding.sh --check-grub-lock runs\"\n" +
		"echo \"$msg\" >&2\n" +
		"${AMASTAN_GRUB_LOGGER:-logger} -t amastan-grub-lock -p auth.warning \"$msg\" 2>/dev/null || true\n" +
		"echo \"# amastan: boot-menu lock suspended (10_linux lost --unrestricted)\"\n" +
		"fi\n"
}

func liveGrubPasswordInstall(staging string) error {
	if priv.SetupDonePresent() {
		return fmt.Errorf("%s", priv.ErrSetupAlreadyDone)
	}
	staging = strings.TrimSpace(staging)
	clean := filepath.Clean(staging)
	if clean != staging || strings.Contains(staging, "..") ||
		(!strings.HasPrefix(clean, "/run/amastan/") && !strings.HasPrefix(clean, "/tmp/amastan-test/")) {
		return fmt.Errorf("staging path not allowed")
	}
	stagingPath := priv.PathInRoot(clean)
	raw, err := os.ReadFile(stagingPath)
	if err != nil {
		return fmt.Errorf("grub password staging: %w", err)
	}
	hash := strings.TrimSpace(string(raw))
	if !grubHashRe.MatchString(hash) {
		return fmt.Errorf("grub password staging: not a grub.pbkdf2.sha512 hash")
	}
	// Removed only once the path and the content are known to be ours (W1-D review P3-3).
	_ = os.Remove(stagingPath)
	// Without --unrestricted on the normal entries, a superuser would make every boot ask
	// for the password. Development images ship no lock: leave them as they are.
	linux, err := os.ReadFile(priv.PathInRoot(grubLinuxScript))
	if err != nil || !grubUnrestrictedRe.Match(linux) {
		fmt.Fprintln(os.Stderr, "grub-password-install: this image has no boot-menu lock (10_linux not --unrestricted); boot-menu password not set")
		return nil
	}
	if err := priv.MkdirAllRoot("/etc/grub.d", 0o755); err != nil {
		return err
	}
	dest := priv.PathInRoot(grubUsersScript)
	previous, prevErr := os.ReadFile(dest)
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, []byte(grubUsersBody(hash)), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o700); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := runUpdateGrub(); err != nil {
		// Put the previous lock back so grub.d and grub.cfg agree again.
		if prevErr == nil {
			_ = os.WriteFile(dest, previous, 0o700)
		} else {
			_ = os.Remove(dest)
		}
		return fmt.Errorf("update-grub: %w (boot-menu password unchanged)", err)
	}
	return nil
}

func runUpdateGrub() error {
	if priv.LiveRoot() != "/" {
		if testUpdateGrub != nil {
			return testUpdateGrub()
		}
		return nil
	}
	out, err := priv.Command(binUpdateGrub).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// --- W9-4: company identity provider (keycloak-init apply / Test) ---

// keycloakBrokerTimeouts stay under the host agent's own limits (120 s apply, 90 s Test).
var keycloakBrokerTimeouts = map[string]time.Duration{
	priv.VerbKeycloakBrokerApply: 110 * time.Second,
	priv.VerbKeycloakBrokerTest:  80 * time.Second,
}

var keycloakBrokerModes = map[string]string{
	priv.VerbKeycloakBrokerApply: "--apply-broker-request",
	priv.VerbKeycloakBrokerTest:  "--test-broker-request",
}

// testKeycloakBrokerRun replaces the docker run under a test live root.
var testKeycloakBrokerRun func(argv []string) error

// keycloakBrokerComposeArgv is the full argv (from "docker") of the one keycloak-init run: the
// staged request mounted read-only, nothing else from the caller. The compose command must be
// "docker compose" with only -p / -f / --profile, and carry --profile sso (keycloak-init is in it).
func keycloakBrokerComposeArgv(composeCmd, verb, reqPath string) ([]string, error) {
	mode, ok := keycloakBrokerModes[verb]
	if !ok {
		return nil, fmt.Errorf("%s is not a keycloak broker verb", verb)
	}
	if !priv.ValidKeycloakBrokerRequest(verb, reqPath) {
		return nil, fmt.Errorf("%s: request file must be its own staged file under /run/amastan/keycloak-broker/", verb)
	}
	tokens := strings.Fields(composeCmd)
	if len(tokens) < 3 || tokens[0] != "docker" || tokens[1] != "compose" {
		return nil, fmt.Errorf("SWG_COMPOSE_CMD must start with \"docker compose\"")
	}
	sso := false
	for i := 2; i < len(tokens); i += 2 {
		if i+1 >= len(tokens) {
			return nil, fmt.Errorf("SWG_COMPOSE_CMD: %s needs a value", tokens[i])
		}
		switch tokens[i] {
		case "-p":
		case "-f":
			if strings.Contains(tokens[i+1], "mgmt-egress") {
				// W9-1 R4g: the overlay is never stored; only a start path (or the Test, below) adds it.
				return nil, fmt.Errorf("SWG_COMPOSE_CMD names the management egress overlay")
			}
		case "--profile":
			sso = sso || tokens[i+1] == "sso"
		default:
			return nil, fmt.Errorf("SWG_COMPOSE_CMD: unexpected token %q", tokens[i])
		}
	}
	if !sso {
		return nil, fmt.Errorf("single sign-on is off (SWG_COMPOSE_CMD has no --profile sso)")
	}
	argv := append([]string{}, tokens...)
	argv = append(argv,
		"run", "--rm", "--no-deps", "-T",
		"-v", reqPath+":/run/broker-request.json:ro",
		"keycloak-init",
		"python3", "/scripts/keycloak_configure_ai_swg.py", mode, "/run/broker-request.json",
	)
	return argv, nil
}

// liveKeycloakBroker runs keycloak-init once. Its stdout (the one-line JSON summary, never the
// secret) goes to the host agent; the request file stays the host agent's to delete.
func liveKeycloakBroker(verb, reqPath string) error {
	env, _ := selftest.LoadRuntimeEnv([]string{priv.RuntimeEnvPath()})
	composeCmd := strings.TrimSpace(env["SWG_COMPOSE_CMD"])
	// Ruling W9-4 LITE: Lite is frozen (no truststore, no shared host check in its render), so both
	// verbs are refused first, before the egress, the model check or keycloak-init.
	if stackenv.ComposeIsLite(composeCmd) {
		return keycloakBrokerRefused(verb, stackenv.KeycloakBrokerLiteDetail)
	}
	if verb == priv.VerbKeycloakBrokerTest {
		return liveKeycloakBrokerTest(composeCmd, reqPath)
	}
	argv, err := keycloakBrokerComposeArgv(composeCmd, verb, reqPath)
	if err != nil {
		return err
	}
	if priv.LiveRoot() != "/" {
		if testKeycloakBrokerRun != nil {
			return testKeycloakBrokerRun(argv)
		}
		return nil
	}
	install, err := keycloakBrokerPreflight(verb, composeCmd, reqPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), keycloakBrokerTimeouts[verb])
	defer cancel()
	return runKeycloakBrokerCompose(ctx, verb, install, argv)
}

// keycloakBrokerPreflight: the installed compose command and a private regular request file.
func keycloakBrokerPreflight(verb, composeCmd, reqPath string) (string, error) {
	install := stackenv.InstallRoot()
	if _, err := stackenv.ValidateComposeCmd(install, composeCmd); err != nil {
		return "", err
	}
	if st, err := os.Lstat(reqPath); err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: request file must be a private regular file", verb)
	}
	return install, nil
}

func runKeycloakBrokerCompose(ctx context.Context, verb, install string, argv []string) error {
	cmd := priv.CommandContext(ctx, "/usr/bin/docker", argv[1:]...)
	cmd.Dir = install
	cmd.Stdout = keycloakBrokerStdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%s: keycloak-init did not finish within %s", verb, keycloakBrokerTimeouts[verb])
		}
		return fmt.Errorf("%s: keycloak-init: %w", verb, err)
	}
	return nil
}

// --- W9-4 ruling Q3: the Test reaches the company provider only by the management egress ---
//
// The stored SWG_COMPOSE_CMD never carries W9-1e's overlay (R4g): only the start paths append it,
// after their host-firewall check. The Test is the one keycloak-init run that calls the provider,
// so it appends the overlay itself, last, when the host firewall's state says the egress is open
// (ready or degraded: SNAT in place), and runs W9-1's model check (amastan_mgmt_egress_gate,
// switch on) on that argv first. Otherwise it does not run: no fall back to the default route.
// The apply only calls Keycloak's admin API on keycloak-internal: unchanged.

const keycloakBrokerEgressOverlay = "compose/overlays/mgmt-egress.yml"

var keycloakBrokerEgressReasons = map[string]string{"management_plane_closed": "the management network is closed"}

// keycloakBrokerStdout carries keycloak-init's summary, or amastan-priv's own when it refuses.
var keycloakBrokerStdout io.Writer = os.Stdout

// testKeycloakBrokerGate replaces W9-1's model check under a test live root; nil there refuses.
var testKeycloakBrokerGate func(compose []string) error

// keycloakBrokerEgressOpen: nil when the host firewall's state file says ready or degraded,
// otherwise the reason, in the words of design §7.2.
func keycloakBrokerEgressOpen() error {
	notReady := func(reason string) error { return fmt.Errorf("the management egress is not ready (%s)", reason) }
	f, err := os.Open(priv.PathInRoot(update.MgmtEgressStateLogical))
	if errors.Is(err, fs.ErrNotExist) {
		return notReady("the management egress state is not written")
	}
	if err != nil {
		return notReady("the management egress state cannot be read")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	var doc struct {
		State  string `json:"state"`
		Reason any    `json:"reason"`
	}
	if err != nil || json.Unmarshal(raw, &doc) != nil {
		return notReady("the management egress state cannot be read")
	}
	switch doc.State {
	case "ready", "degraded":
		return nil
	case "not_ready":
		reason, _ := doc.Reason.(string)
		if reason = strings.TrimSpace(reason); reason == "" {
			reason = "no reason given"
		}
		if r := []rune(reason); len(r) > 200 {
			reason = string(r[:200])
		}
		if plain, ok := keycloakBrokerEgressReasons[reason]; ok {
			reason = plain
		}
		return notReady(reason)
	}
	return notReady("the management egress state cannot be read")
}

// keycloakBrokerEgressArgv is the Test's argv with the overlay as its last compose file, and the
// compose part of it (what the model check renders).
func keycloakBrokerEgressArgv(composeCmd, reqPath string) (argv, compose []string, err error) {
	base, err := keycloakBrokerComposeArgv(composeCmd, priv.VerbKeycloakBrokerTest, reqPath)
	if err != nil {
		return nil, nil, err
	}
	n := len(strings.Fields(composeCmd))
	compose = append(append([]string{}, base[:n]...), "-f", keycloakBrokerEgressOverlay)
	return append(append([]string{}, compose...), base[n:]...), compose, nil
}

// keycloakBrokerGateScript sources the shipped stack-prepare library (as its tests do) and runs its
// management egress gate with the switch on. die prints the gate's code on stdout.
const keycloakBrokerGateScript = `set -euo pipefail
ROOT=$1; LIB=$2; shift 2
log() { printf '%s\n' "$*" >&2; }
die() { printf '%s\n' "$*"; exit 1; }
source "$LIB"
AMASTAN_MGMT_EGRESS=on amastan_mgmt_egress_gate "$@"`

// keycloakBrokerEgressGate runs W9-1's model check on compose (from "docker"; docker is the binary
// the check renders with). A refusal names the gate's code.
func keycloakBrokerEgressGate(ctx context.Context, install, docker string, compose []string) error {
	lib := filepath.Join(install, "scripts/appliance/stack-prepare/lib-stack-prepare.sh")
	args := append([]string{"-c", keycloakBrokerGateScript, "amastan-priv", install, lib, docker}, compose[1:]...)
	cmd := priv.CommandContext(ctx, "/bin/bash", args...)
	cmd.Dir = install
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		code := strings.TrimSpace(lines[len(lines)-1])
		if !regexp.MustCompile(`^[a-z_:.0-9-]{1,120}$`).MatchString(code) {
			code = "mgmt_egress_render_failed"
		}
		return fmt.Errorf("the management egress model check refused the Test (%s)", code)
	}
	return nil
}

// keycloakBrokerRefused prints a failed summary with detail (keycloak-init's shape) and returns it.
func keycloakBrokerRefused(verb, detail string) error {
	line, _ := json.Marshal(map[string]any{"state": "failed", "ok": false, "detail": detail})
	_, _ = fmt.Fprintln(keycloakBrokerStdout, string(line))
	return fmt.Errorf("%s: %s", verb, detail)
}

// keycloakBrokerTestRefused prints the summary the host agent shows (keycloak-init's own shape)
// and returns the refusal.
func keycloakBrokerTestRefused(err error) error {
	line, _ := json.Marshal(map[string]any{"state": "failed", "ok": false, "detail": "the Test did not run: " + err.Error()})
	_, _ = fmt.Fprintln(keycloakBrokerStdout, string(line))
	return fmt.Errorf("%s: %w", priv.VerbKeycloakBrokerTest, err)
}

func liveKeycloakBrokerTest(composeCmd, reqPath string) error {
	verb := priv.VerbKeycloakBrokerTest
	argv, compose, err := keycloakBrokerEgressArgv(composeCmd, reqPath)
	if err != nil {
		return err
	}
	if err := keycloakBrokerEgressOpen(); err != nil {
		return keycloakBrokerTestRefused(err)
	}
	if priv.LiveRoot() != "/" {
		if testKeycloakBrokerGate == nil {
			return keycloakBrokerTestRefused(errors.New("the management egress model check is not available"))
		}
		if err := testKeycloakBrokerGate(compose); err != nil {
			return keycloakBrokerTestRefused(err)
		}
		if testKeycloakBrokerRun != nil {
			return testKeycloakBrokerRun(argv)
		}
		return nil
	}
	install, err := keycloakBrokerPreflight(verb, composeCmd, reqPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), keycloakBrokerTimeouts[verb])
	defer cancel()
	if err := keycloakBrokerEgressGate(ctx, install, "/usr/bin/docker", compose); err != nil {
		return keycloakBrokerTestRefused(err)
	}
	return runKeycloakBrokerCompose(ctx, verb, install, argv)
}
