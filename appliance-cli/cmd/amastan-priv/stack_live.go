package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// liveStackDotenvMergeMissing is the supported post-setup.done upgrade path: mint any
// GenerateSecrets key that is still missing from the stack .env (including
// AUDIT_CHAIN_SIGNING_KEY). Existing values are never changed; the value is never logged.
//
// The per-service secrets files (secrets/<service>.env) are then written from the .env, whether
// a key was added or not: an appliance installed before those files existed gets them here, and
// they are current before anything renders a compose file. A failure fails the verb.
func liveStackDotenvMergeMissing() error {
	path := stackenv.DotEnvPath()
	mgmt := ""
	data := ""
	if vars, err := stackenv.ParseDotenv(path); err == nil {
		mgmt = vars["SWG_MGMT_IP"]
		data = vars["SWG_DATA_IP"]
	}
	added, logLines, err := stackenv.MergeMissingGeneratedSecrets(path, mgmt, data)
	if err != nil {
		return err
	}
	for _, line := range logLines {
		fmt.Fprintln(os.Stderr, "amastan-priv: "+line)
	}
	_ = added
	// Non-secret upgrade defaults (SWG_SSO_ENABLED=1 when missing). Never changes an existing value.
	_, upLogs, err := stackenv.EnsureUpgradeDefaults(path)
	if err != nil {
		return err
	}
	for _, line := range upLogs {
		fmt.Fprintln(os.Stderr, "amastan-priv: "+line)
	}
	// Last, from the .env as the two steps above left it: the per-service secrets files.
	return stackenv.WriteServiceSecretsFromDotenv(stackenv.InstallRoot(), path)
}

func liveStackDotenvInstall(staging string) error {
	if priv.SetupDonePresent() {
		return fmt.Errorf("%s", priv.ErrSetupAlreadyDone)
	}
	staging = strings.TrimSpace(staging)
	if !strings.HasPrefix(staging, "/run/amastan/") && !strings.HasPrefix(staging, "/tmp/amastan-test/") {
		return fmt.Errorf("staging path not allowed")
	}
	vars, err := stackenv.ParseDotenv(staging)
	if err != nil {
		return err
	}
	// The appliance id is created here, once, before the first stack start, so
	// the sidecar adopts it as the licence deployment_id (SWG_APPLIANCE_ID) and
	// break-glass bundles can be issued for it (docs/ops/breakglass.md).
	id, err := identity.Ensure(priv.PathInRoot(identity.Path))
	if err != nil {
		return fmt.Errorf("appliance id: %w", err)
	}
	vars[identity.DotenvKey] = id
	// Installs the .env and, from it, secrets/<service>.env (W2-K2): Setup validates the
	// compose files right after this verb, and they name those files as required env_file.
	if err := stackenv.InstallDotenv(vars); err != nil {
		return err
	}
	_ = os.Remove(staging)
	if err := stackenv.EnsureJWTKeypair(); err != nil {
		return err
	}
	return nil
}

// liveConsolePasswordInstall stores the console password hash Setup staged
// (argon2id, never the password) as /etc/amastan/console-password.argon2 (0600).
// The console unlocks with it (sessionlock.FilePasswordVerifier).
func liveConsolePasswordInstall(staging string) error {
	if priv.SetupDonePresent() {
		return fmt.Errorf("%s", priv.ErrSetupAlreadyDone)
	}
	staging = strings.TrimSpace(staging)
	if !strings.HasPrefix(staging, "/run/amastan/") && !strings.HasPrefix(staging, "/tmp/amastan-test/") {
		return fmt.Errorf("staging path not allowed")
	}
	if err := priv.MkdirAllRoot("/etc/amastan", 0o750); err != nil {
		return err
	}
	return sessionlock.InstallPasswordHash(priv.PathInRoot(staging), priv.PathInRoot(diskencrypt.ConsolePasswordHashPath))
}

// SetupStackStartMarker lets amastan-stack.service start during Setup's first
// stack start (ConditionPathExists=|… in packaging/image/files/amastan-stack.service).
// It lives on tmpfs, so it does not survive a power cut.
const SetupStackStartMarker = "/run/amastan/setup-stack-start"

func liveSetupFinish() error {
	if priv.SetupDonePresent() {
		return fmt.Errorf("%s", priv.ErrSetupAlreadyDone)
	}
	done := priv.PathInRoot("/etc/amastan/setup.done")
	pending := priv.PathInRoot(SetupStackStartMarker)
	if err := priv.MkdirAllRoot("/etc/amastan", 0o750); err != nil {
		return err
	}
	if err := priv.MkdirAllRoot("/run/amastan", 0o700); err != nil {
		return err
	}
	// setup.done is written only after the stack started. It used to be written
	// first (the unit needed it): a power cut during the first start left Setup
	// marked done with no stack, and tty1 never offered Setup again.
	if err := os.WriteFile(pending, []byte("starting\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(pending)
	start := startStack
	if priv.LiveRoot() != "/" {
		start = testStackStarter
	}
	if start != nil {
		if err := start(); err != nil {
			return err
		}
	}
	return writeFileSync(done, []byte("ok\n"), 0o644)
}

// writeFileSync writes and fsyncs the file and its directory, so the marker is
// on disk once Setup reports success.
func writeFileSync(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// testStackStarter replaces systemctl under a test live root (tests only).
var testStackStarter func() error

func startStack() error {
	out, err := priv.Command(priv.BinSystemctl, "start", "amastan-stack.service").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl start amastan-stack.service: %w: %s%s", err, strings.TrimSpace(string(out)), stackJournalTail())
	}
	if err := priv.Command(priv.BinSystemctl, "is-active", "amastan-stack.service").Run(); err != nil {
		return fmt.Errorf("amastan-stack.service not active after start%s", stackJournalTail())
	}
	return nil
}

// stackJournalTail returns the last stack log lines, so the operator sees the
// cause on the Setup screen (the appliance gives no shell during setup).
func stackJournalTail() string {
	// Only the start script's own lines (systemd's "Failed with result ..." lines
	// carry another identifier). rc9 showed those systemd lines instead of the
	// real error, so the operator saw nothing useful on the Setup screen.
	out, err := priv.Command(priv.BinJournalctl, "-u", "amastan-stack.service",
		"SYSLOG_IDENTIFIER=amastan-stack-up", "-n", "40", "-o", "cat", "--no-pager").Output()
	if err != nil {
		return ""
	}
	if msg := pickStackError(string(out)); msg != "" {
		return ": " + msg
	}
	return ""
}

// pickStackError returns the last "amastan-stack-up: ..." line (its log/die
// messages), or the last non-empty line when there is none.
func pickStackError(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := ""
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" {
			continue
		}
		if last == "" {
			last = l
		}
		if strings.HasPrefix(l, "amastan-stack-up:") {
			return strings.TrimSpace(strings.TrimPrefix(l, "amastan-stack-up:"))
		}
	}
	return last
}
