package setup

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/crypto/pbkdf2"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// applianceAdminUIScheme is the one Admin UI scheme a Setup apply produces. The
// compose argv, /opt/amastan/.env and /etc/amastan/runtime.env must all agree.
const applianceAdminUIScheme = "https"

// ApplyConfig drives setup apply after the wizard or answers.yaml.
type ApplyConfig struct {
	Stdout        io.Writer
	Stderr        io.Writer
	Runner        plan.Runner
	FakeRecord    bool // AMASTAN_SETUP_APPLY_FAKE: priv verbs recorded, dotenv direct
	AdminPassword string
	// DiskLiveVerify overrides the default live LUKS check (tests). Non-nil always runs the check,
	// including under the disposable-VM test marker. Nil on a production host uses amastan-priv.
	DiskLiveVerify func() error
}

// ApplyResult is the honest outcome shown on the final wizard screen.
type ApplyResult struct {
	Verbs         []string
	StackActive   bool
	StackDetail   string
	AIBlocked     bool
	AIBlockReason string
}

// FullApply runs disk enrolment gate → identity → secrets → runtime → network → host firewall
// → setup.done → stack.
func FullApply(d Draft, cur plan.Current, cfg ApplyConfig) (ApplyResult, error) {
	if cfg.Runner == nil {
		return ApplyResult{}, fmt.Errorf("apply: no runner")
	}
	// W2-M (F-068): every copy of the image shares the factory disk key until the Storage step
	// has re-encrypted the disk and removed the factory key slot. Nothing below may reach the
	// disk before that (.env, JWT key, password hashes, runtime.env, setup.done), so the gate
	// comes first, for every caller, whatever d.Storage.DiskEncAck says, and fails closed.
	if err := diskencrypt.RequireEnrolmentFinalized(diskStateRoot()); err != nil {
		return ApplyResult{}, fmt.Errorf("step storage: %w", err)
	}
	if live := cfg.diskLiveVerify(); live != nil {
		if err := live(); err != nil {
			return ApplyResult{}, fmt.Errorf("step storage: %w", err)
		}
	}
	adminPW := cfg.AdminPassword
	if adminPW == "" {
		adminPW = d.Accounts.AdminPassword
	}
	if adminPW == "" {
		if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_SETUP_ADMIN_PASSWORD"); ok {
			adminPW = p
		}
	}
	if adminPW == "" {
		return ApplyResult{}, fmt.Errorf("step accounts: admin password required (collect in wizard or AMASTAN_SETUP_ADMIN_PASSWORD for unattended tests)")
	}
	hash, err := stackenv.HashAdminPassword(adminPW)
	d.Accounts.AdminPassword = ""
	adminPW = ""
	if err != nil {
		return ApplyResult{}, fmt.Errorf("step accounts: %w", err)
	}
	// The console password unlocks the tty1 console. Only its argon2id hash is
	// kept (/etc/amastan/console-password.argon2, via amastan-priv); before r1 it
	// was asked for, validated and then thrown away, so the console stayed locked.
	if d.Accounts.ConsolePassword == "" {
		return ApplyResult{}, fmt.Errorf("step accounts: console password required")
	}
	consoleHash, err := sessionlock.HashPassword(d.Accounts.ConsolePassword)
	if err != nil {
		d.Accounts.ConsolePassword = ""
		return ApplyResult{}, fmt.Errorf("step accounts: console password: %w", err)
	}
	// Boot-menu password (CTO ruling after W1-D fix round 3, Q4): by default (design B) the
	// image's random hash, which nobody holds, stays and nothing is derived from the console
	// password. Design A (boot-menu password = console password) only when the image setting
	// /etc/amastan/boot-menu-password says "console" (build-qcow2.sh
	// --boot-menu-password-from-console); then only its PBKDF2 hash leaves this process.
	grubHash := ""
	if bootMenuPasswordFromConsole() {
		grubHash, err = GrubPBKDF2(d.Accounts.ConsolePassword)
		if err != nil {
			d.Accounts.ConsolePassword = ""
			return ApplyResult{}, fmt.Errorf("step accounts: boot-menu password: %w", err)
		}
	}
	d.Accounts.ConsolePassword = ""

	mgmtIP, err := stackenv.HostFromCIDR(d.Network.MgmtAddr)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("step network: mgmt address: %w", err)
	}
	dataIP, err := stackenv.HostFromCIDR(d.Network.DataAddr)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("step network: data address: %w", err)
	}
	if d.Network.MgmtDHCP || d.Network.DataDHCP {
		return ApplyResult{}, fmt.Errorf("step network: DHCP is not supported yet; enter a static address")
	}
	if err := stackenv.ValidatePlanes(mgmtIP, dataIP); err != nil {
		return ApplyResult{}, fmt.Errorf("step network: %w", err)
	}

	installRoot := stackenv.InstallRoot()
	if err := stackenv.EnsureInstallDirs(); err != nil {
		return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
	}

	onDisk, err := stackenv.ParseDotenv(stackenv.DotEnvPath())
	if err != nil {
		return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
	}
	generated, err := stackenv.GenerateSecrets(onDisk, mgmtIP, dataIP)
	if err != nil {
		return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
	}
	sku, err := stackenv.LoadSKUEnv(installRoot, string(d.Pack))
	if err != nil {
		return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
	}
	for k, v := range sku {
		if _, ok := generated[k]; !ok {
			generated[k] = v
		}
	}
	if err := stackenv.MergeReleaseEnv(generated); err != nil {
		return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
	}
	generated["ADMIN_PASSWORD_HASH"] = hash
	// The sidecar's local admin account (the Admin UI's login) uses this name; it was
	// hard-coded "admin" in compose, so the username chosen in Setup never applied.
	if u := strings.TrimSpace(d.Accounts.AdminUser); u != "" {
		generated["ADMIN_USERNAME"] = u
	}
	generated["SWG_MGMT_IP"] = mgmtIP
	generated["SWG_DATA_IP"] = dataIP
	generated["ADMIN_UI_SCHEME"] = applianceAdminUIScheme
	// W2-L: new installs default SSO off unless Setup chose directory/SSO sign-in.
	generated["SWG_SSO_ENABLED"] = stackenv.SSOEnabledForNewInstall(d.Directory.Skipped, d.Directory.URL)
	// W2-F (Q2): two-step sign-in on for a new install is not set here. The write that creates
	// the stack .env adds it, and only that one (stackenv.NewInstallDefaultKeys, MergeDotenv).
	if fqdn := strings.TrimSpace(d.Identity.AdminFQDN); fqdn != "" {
		generated["SWG_ADMIN_FQDN"] = fqdn
	}
	if diskencrypt.TestOverridesActive() {
		if err := stackenv.PrepareGoblinApplianceForSetup(installRoot, mgmtIP, dataIP, generated); err != nil {
			return ApplyResult{}, fmt.Errorf("step goblin: %w", err)
		}
	}
	if err := stackenv.EnsureComposeInterpolation(installRoot, generated); err != nil {
		return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
	}
	if err := stackenv.ValidatePlanes(generated["SWG_MGMT_IP"], generated["SWG_DATA_IP"]); err != nil {
		return ApplyResult{}, err
	}

	// Re-run platform preflight at apply time. Never trust a missing or stale draft snapshot
	// (OfferAIParts used to treat "never run" as AI allowed).
	d.Preflight = RunPreflight()

	// A test module list (AMASTAN_COMMUNITY_MODULES, honoured only under the disposable-VM marker:
	// W9-SEC1 R4) is written to runtime.env with the resolved list, so the stack and the overlay see
	// what Setup used. No override: the pack defaults.
	// Without AVX/SSE4.2, force a module list that never starts Triton (or other AI services).
	envModules := stackenv.CommunityModulesFromTestEnv()
	stackPlan := PlanApplyStack(d, envModules)
	moduleOverride := envModules
	if stackPlan.AIBlocked {
		moduleOverride = stackPlan.ModulesCSV
	}
	// The SSO switch of this apply decides the sso profile of the argv (W2-L): the value just
	// put in `generated`, not the one of an earlier .env. So the compose validation below covers
	// the Keycloak services when a directory was chosen, and the stored command agrees with
	// the switch written to .env and runtime.env.
	composeCmd, modulesEnabled, err := stackenv.CommunityComposeAndModulesForSSO(installRoot, string(d.Pack), applianceAdminUIScheme, moduleOverride, generated["SWG_SSO_ENABLED"])
	if err != nil {
		return ApplyResult{}, fmt.Errorf("step runtime: compose argv: %w", err)
	}

	if cfg.FakeRecord || diskencrypt.TestOverridesActive() {
		if err := stackenv.InstallDotenv(generated); err != nil {
			return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
		}
		if err := stackenv.EnsureJWTKeypair(); err != nil {
			// tests without openssl still pass merge tests
			if !cfg.FakeRecord {
				return ApplyResult{}, fmt.Errorf("step secrets: jwt: %w", err)
			}
		}
	} else {
		staging := stackenv.DotenvStagingPath()
		if err := os.MkdirAll(filepathDir(staging), 0o750); err != nil {
			return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
		}
		if err := stackenv.WriteStagingDotenv(staging, generated); err != nil {
			return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
		}
		defer os.Remove(staging)
		if err := cfg.Runner.Run("stack-dotenv-install", staging); err != nil {
			return ApplyResult{}, fmt.Errorf("step secrets: %w", err)
		}
		if !diskencrypt.TestOverridesActive() {
			if err := cfg.Runner.Run("goblin-render-env"); err != nil {
				_ = stackenv.RestoreDotenvFromPrev(installRoot)
				return ApplyResult{}, fmt.Errorf("step goblin: %w", err)
			}
			if err := cfg.Runner.Run("goblin-install-firewall"); err != nil {
				_ = stackenv.RestoreDotenvFromPrev(installRoot)
				return ApplyResult{}, fmt.Errorf("step goblin: %w", err)
			}
		}
	}

	if err := stackenv.ValidateComposeConfig(installRoot, composeCmd, stackenv.DotEnvPath()); err != nil {
		if !strings.Contains(err.Error(), "skip compose validate") {
			if !cfg.FakeRecord && !diskencrypt.TestOverridesActive() {
				_ = stackenv.RestoreDotenvFromPrev(installRoot)
			}
			return ApplyResult{}, fmt.Errorf("step secrets: compose validate: %w", err)
		}
	}

	var applied []string
	applied, err = plan.Apply(cur, DesiredFromDraft(d), cfg.Runner)
	if err != nil {
		return ApplyResult{Verbs: applied}, err
	}

	runtimeSets := []string{
		"SWG_MGMT_IP=" + mgmtIP,
		"SWG_DATA_IP=" + dataIP,
		"SWG_COMPOSE_CMD=" + composeCmd,
		"SWG_LICENSE_KEY_FILE=" + stackenv.LicenseKeyFile(),
		"ADMIN_UI_SCHEME=" + applianceAdminUIScheme,
		"ENVIRONMENT=production",
		"SWG_LAYOUT=" + generated["SWG_LAYOUT"],
		"GOBLIN_LICENCE_MAX_SESSIONS=" + firstNonEmpty(generated["GOBLIN_LICENCE_MAX_SESSIONS"], "10"),
		"SWG_SSO_ENABLED=" + generated["SWG_SSO_ENABLED"],
	}
	if moduleOverride != "" {
		runtimeSets = append(runtimeSets,
			"AMASTAN_COMMUNITY_MODULES="+moduleOverride,
			"SWG_MODULES_ENABLED="+modulesEnabled)
	}
	// SWG_ML_DISABLED from pack × AI block (RuntimeMLDisabledValue): Lite always "1";
	// AI-capable + blocked → "1"; AI-capable + AVX → explicit empty clear of a prior AI-off.
	runtimeSets = append(runtimeSets, "SWG_ML_DISABLED="+RuntimeMLDisabledValue(d.Pack, stackPlan.AIBlocked))
	if disk := strings.TrimSpace(d.Storage.DataDisk); disk == "none" {
		if err := cfg.Runner.Run("runtime-set", "SWG_DATA_DISK=none"); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step storage: %w", err)
		}
		applied = append(applied, "runtime-set")
		if err := cfg.Runner.Run("runtime-set", "SWG_DATA_ROOT=/var/lib/amastan"); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step storage: %w", err)
		}
		applied = append(applied, "runtime-set")
	} else if disk != "" {
		// W4-HW-d: apply the chosen empty disk through the same priv verb (confined).
		if err := cfg.Runner.Run("data-disk-enrol", disk); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step storage: data-disk-enrol: %w", err)
		}
		applied = append(applied, "data-disk-enrol")
		if err := cfg.Runner.Run("runtime-set", "SWG_DATA_DISK="+disk); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step storage: %w", err)
		}
		applied = append(applied, "runtime-set")
		if err := cfg.Runner.Run("runtime-set", "SWG_DATA_ROOT=/var/lib/amastan/data"); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step storage: %w", err)
		}
		applied = append(applied, "runtime-set")
	}
	for _, kv := range runtimeSets {
		if err := cfg.Runner.Run("runtime-set", kv); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step runtime-set: %w", err)
		}
		applied = append(applied, "runtime-set")
	}

	// Host firewall (F-004): default-deny inbound per interface, built from the addresses
	// the network step configured and runtime-set just recorded. amastan-priv tests the rule
	// set before loading it; on failure the previous rules stay and Setup stops here.
	if err := cfg.Runner.Run("host-firewall-apply"); err != nil {
		return ApplyResult{Verbs: applied}, fmt.Errorf("step firewall: %w", err)
	}
	applied = append(applied, "host-firewall-apply")
	firewallNote := hostFirewallWaitingNote()

	if err := installConsolePasswordHash(cfg, consoleHash); err != nil {
		return ApplyResult{Verbs: applied}, fmt.Errorf("step accounts: %w", err)
	}
	applied = append(applied, "console-password-install")

	if grubHash != "" {
		if err := installGrubPasswordHash(cfg, grubHash); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step accounts: boot-menu password: %w", err)
		}
		applied = append(applied, "grub-password-install")
	}
	grubHash = ""

	if cfg.FakeRecord {
		if err := touchSetupDone(); err != nil {
			return ApplyResult{Verbs: applied}, fmt.Errorf("step setup.done: %w", err)
		}
		return ApplyResult{
			Verbs:         applied,
			StackActive:   false,
			StackDetail:   proofBuildNote() + "fixture apply — stack not started (AMASTAN_SETUP_APPLY_FAKE)" + firewallNote,
			AIBlocked:     stackPlan.AIBlocked,
			AIBlockReason: stackPlan.AIReason,
		}, nil
	}

	if err := cfg.Runner.Run("setup-finish"); err != nil {
		return ApplyResult{Verbs: applied}, fmt.Errorf("step setup.finish: %w", err)
	}
	applied = append(applied, "setup-finish")

	active, detail := stackState(cfg)
	return ApplyResult{
		Verbs:         applied,
		StackActive:   active,
		StackDetail:   proofBuildNote() + detail + firewallNote,
		AIBlocked:     stackPlan.AIBlocked,
		AIBlockReason: stackPlan.AIReason,
	}, nil
}

const defaultConsolePasswordStaging = "/run/amastan/console-password.staging"

func consolePasswordStagingPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_CONSOLE_PASSWORD_STAGING"); ok && p != "" {
		return p
	}
	return defaultConsolePasswordStaging
}

// installConsolePasswordHash stages the hash (0600, never the password) and has
// amastan-priv console-password-install move it to /etc/amastan.
func installConsolePasswordHash(cfg ApplyConfig, hash string) error {
	if cfg.FakeRecord {
		// Fixture apply: record the verb (priv.Parse runs) and write the hash only
		// to a test-overridden path, never to the host's /etc/amastan.
		if err := cfg.Runner.Run("console-password-install", defaultConsolePasswordStaging); err != nil {
			return err
		}
		dest, ok := diskencrypt.ResolveTestEnv("AMASTAN_CONSOLE_PASSWORD_HASH")
		if !ok || dest == "" {
			return nil
		}
		if err := os.MkdirAll(filepathDir(dest), 0o750); err != nil {
			return err
		}
		return os.WriteFile(dest, []byte(hash+"\n"), 0o600)
	}
	staging := consolePasswordStagingPath()
	if err := os.MkdirAll(filepathDir(staging), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(staging, []byte(hash+"\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(staging)
	return cfg.Runner.Run("console-password-install", staging)
}

// PBKDF2-HMAC-SHA512 with a 64-byte salt and key, as grub-mkpasswd-pbkdf2 makes, but 2 000 000
// rounds instead of its 10 000: the hash sits in /boot/grub/grub.cfg on the unencrypted /boot
// (W1-D review P2-4). One check costs about 0.9 s on the build host, at the prompt only.
const (
	grubPBKDF2Rounds = 2000000
	grubPBKDF2Bytes  = 64
)

// GrubPBKDF2 returns grub.pbkdf2.sha512.<rounds>.<SALT>.<KEY> for password_pbkdf2.
func GrubPBKDF2(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("empty password")
	}
	salt := make([]byte, grubPBKDF2Bytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return grubPBKDF2WithSalt(password, salt, grubPBKDF2Rounds), nil
}

func grubPBKDF2WithSalt(password string, salt []byte, rounds int) string {
	key := pbkdf2.Key([]byte(password), salt, rounds, grubPBKDF2Bytes, sha512.New)
	return fmt.Sprintf("grub.pbkdf2.sha512.%d.%s.%s", rounds,
		strings.ToUpper(hex.EncodeToString(salt)), strings.ToUpper(hex.EncodeToString(key)))
}

// BootMenuPasswordPolicyPath is the image setting for the boot-menu password. Absent (the
// default, design B): Setup leaves the build's random hash. Exactly "console": design A, Setup
// sets the boot-menu password (GRUB user amastan) to the console password. Written only by
// build-qcow2.sh --boot-menu-password-from-console (01-install-amastan-host.sh installs it).
const BootMenuPasswordPolicyPath = "/etc/amastan/boot-menu-password"

// BootMenuPasswordFromConsole is the only value that turns design A on.
const BootMenuPasswordFromConsole = "console"

func bootMenuPasswordFromConsole() bool {
	path := BootMenuPasswordPolicyPath
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_BOOT_MENU_PASSWORD_POLICY"); ok && p != "" {
		path = p
	}
	b, err := os.ReadFile(path)
	return err == nil && strings.TrimSpace(string(b)) == BootMenuPasswordFromConsole
}

// ProofBuildMarkerPath marks a QA proof build (build-qcow2.sh --proof-build): its boot-menu
// hash was supplied at build, so the boot-menu password is known. Setup says so.
const ProofBuildMarkerPath = "/etc/amastan/proof-build"

func proofBuildNote() string {
	path := ProofBuildMarkerPath
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_PROOF_BUILD_MARKER"); ok && p != "" {
		path = p
	}
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return "PROOF BUILD (boot-menu password known to the QA team): not for customers; "
}

const defaultHostFirewallState = "/run/amastan/host-firewall.state"

// hostFirewallWaitingNote reads the state amastan-host-firewall.sh apply wrote and names every
// plane still waiting for its address or link (W1-D review P2-3). That plane stays closed;
// amastan-host-firewall-check.timer opens it once the address is up.
func hostFirewallWaitingNote() string {
	path := defaultHostFirewallState
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_HOST_FIREWALL_STATE"); ok && p != "" {
		path = p
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var notes []string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "waiting="); ok {
			plane, reason, _ := strings.Cut(v, " ")
			name := map[string]string{"mgmt": "management", "data": "data"}[plane]
			if name == "" {
				name = plane
			}
			notes = append(notes, fmt.Sprintf("%s plane waiting: %s (closed until it is up; it opens by itself within a minute)", name, reason))
		} else if v, ok := strings.CutPrefix(line, "invalid="); ok {
			notes = append(notes, "firewall: "+v+" (both planes closed)")
		}
	}
	if len(notes) == 0 {
		return ""
	}
	return "; host firewall: " + strings.Join(notes, "; ")
}

const defaultGrubPasswordStaging = "/run/amastan/grub-password.staging"

// grubPasswordStagingPath sits next to the console password staging file
// (/run/amastan in production, the test's directory under a disposable marker).
func grubPasswordStagingPath() string {
	return filepathDir(consolePasswordStagingPath()) + "/grub-password.staging"
}

// installGrubPasswordHash stages the PBKDF2 hash (0600) for amastan-priv grub-password-install.
func installGrubPasswordHash(cfg ApplyConfig, hash string) error {
	if cfg.FakeRecord {
		if err := cfg.Runner.Run("grub-password-install", defaultGrubPasswordStaging); err != nil {
			return err
		}
		dest, ok := diskencrypt.ResolveTestEnv("AMASTAN_GRUB_PASSWORD_HASH")
		if !ok || dest == "" {
			return nil
		}
		if err := os.MkdirAll(filepathDir(dest), 0o750); err != nil {
			return err
		}
		return os.WriteFile(dest, []byte(hash+"\n"), 0o600)
	}
	staging := grubPasswordStagingPath()
	if err := os.MkdirAll(filepathDir(staging), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(staging, []byte(hash+"\n"), 0o600); err != nil {
		return err
	}
	defer os.Remove(staging)
	return cfg.Runner.Run("grub-password-install", staging)
}

// diskStateRoot is where disk-encryption.json is read: the live host, or the disposable-test
// root (the same resolution as diskEnrolmentComplete in validate.go).
func diskStateRoot() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_DISK_ENCRYPT_ROOT"); ok && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	return ""
}

// diskLiveVerify selects the live LUKS check for this apply. Returns nil when the disposable-VM
// test marker is active and no override was injected (unit fixtures).
func (cfg ApplyConfig) diskLiveVerify() func() error {
	if cfg.DiskLiveVerify != nil {
		return cfg.DiskLiveVerify
	}
	if diskencrypt.TestOverridesActive() {
		return nil
	}
	return func() error {
		var priv execPrivDisk
		return priv.RunDiskVerifyFinalized()
	}
}

func filepathDir(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return p
}

func touchSetupDone() error {
	path := stackenv.SetupDonePath()
	if err := os.MkdirAll(filepathDir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, []byte("ok\n"), 0o644)
}

func stackState(cfg ApplyConfig) (bool, string) {
	if cfg.FakeRecord {
		return false, "not started (dry fixture)"
	}
	if _, err := os.Stat(stackenv.SetupDonePath()); err != nil {
		return false, "setup.done missing"
	}
	return true, "amastan-stack.service started (verify with: systemctl is-active amastan-stack.service)"
}
