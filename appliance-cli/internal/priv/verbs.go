// Package priv is the D-10 privileged helper allowlist (no shell).
package priv

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/datadisk"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// Allowed verbs for amastan-priv. Argument grammar is checked before exec.
const (
	VerbSetHostname                = "set-hostname"
	VerbSetTimezone                = "set-timezone"
	VerbSetNTP                     = "set-ntp"
	VerbRuntimeSet                 = "runtime-set"
	VerbNetplanWrite               = "netplan-write"
	VerbNetplanApply               = "netplan-apply"
	VerbNetplanRollback            = "netplan-rollback"
	VerbProbeGateway               = "probe-gateway"
	VerbUserEnsure                 = "user-ensure"
	VerbDiskEnrolStep              = "disk-enrol-step"
	VerbDiskStatus                 = "disk-status"
	VerbMarkDiskEncryptionRequired = "mark-disk-encryption-required"
	VerbApplyRollback              = "apply-rollback"
	VerbStackDotenvInstall         = "stack-dotenv-install"
	// VerbStackDotenvMergeMissing adds empty GenerateSecrets keys to .env after setup.done
	// (W2-K2 / F-032 upgrade). Never overwrites an existing value.
	VerbStackDotenvMergeMissing = "stack-dotenv-merge-missing"
	VerbGoblinRenderEnv         = "goblin-render-env"
	VerbGoblinInstallFirewall   = "goblin-install-firewall"
	VerbSetupFinish             = "setup-finish"
	VerbConsolePasswordInstall  = "console-password-install"
	// VerbAdminNameSet changes the Admin UI name after Setup ("-" clears it).
	VerbAdminNameSet = "admin-name-set"
	// VerbStackRestart restarts amastan-stack (systemctl restart amastan-stack); no arguments.
	VerbStackRestart = "stack-restart"
	// VerbHostFirewallApply loads the host firewall (packaging/host/firewall/amastan-host-firewall.sh
	// apply) from the addresses in runtime.env; no arguments. Console-only (Setup), never over SSH.
	VerbHostFirewallApply = "host-firewall-apply"
	// VerbGrubPasswordInstall sets the GRUB boot-menu password (user amastan) from a staged
	// PBKDF2 hash of the console password (CTO ruling Q4). Console-only (Setup), first boot only.
	VerbGrubPasswordInstall = "grub-password-install"
	// VerbChangeMgmtAddress / VerbChangeDataAddress: post-Setup plane address change (F-110 / W3-N).
	// Same CIDR validation as Setup; netplan try + runtime.env update through amastan-priv.
	VerbChangeMgmtAddress = "change-mgmt-address"
	VerbChangeDataAddress = "change-data-address"
	// VerbGrowRoot: W4-HW-d "Use new disk space" — re-run partition/LUKS/ext4 grow (no reboot).
	VerbGrowRoot = "grow-root"
	// VerbDataDiskEnrol: encrypt and mount an empty extra data disk (W4-HW-d).
	VerbDataDiskEnrol = "data-disk-enrol"
	// W4-U offline update (console/root only — never over SSH).
	VerbUpdateStage       = "update-stage"
	VerbUpdateApply       = "update-apply"
	VerbUpdateRollback    = "update-rollback"
	VerbUpdateBootRecover = "update-boot-recover"
	// VerbMetricsPush starts, reloads (SIGHUP) or stops the W9-2 metrics-push service; amastan-agent
	// only, after it wrote /var/lib/amastan/metrics-push. Never over SSH.
	VerbMetricsPush = "metrics-push"
	// VerbOwnMonitoring turns W9-6 "Use my monitoring" on or off: the module resolver decides what
	// stops or starts (never Prometheus or Alertmanager). amastan-agent only. Never over SSH.
	VerbOwnMonitoring = "own-monitoring"
	// W9-4: keycloak-init applies / Tests the company identity provider the console saved, from one
	// staged request file (host agent only; never over SSH, never a secret on the command line).
	VerbKeycloakBrokerApply = "keycloak-broker-apply"
	VerbKeycloakBrokerTest  = "keycloak-broker-test"
)

// OwnMonitoringRefused starts the error amastan-priv own-monitoring returns for ruling W9-6 Q3 (the
// operator's module list names obs_full while the switch would be on); amastan-agent maps it to 409.
const OwnMonitoringRefused = "own-monitoring refused:"

// Each broker verb takes only its own staged file (apply: req-<n>.json may carry the client
// secret; test: test-<n>.json never does). Not validStagingPath: no /tmp/amastan-test here.
var keycloakBrokerPathRe = map[string]*regexp.Regexp{
	VerbKeycloakBrokerApply: regexp.MustCompile(`^/run/amastan/keycloak-broker/req-[0-9]{1,12}\.json$`),
	VerbKeycloakBrokerTest:  regexp.MustCompile(`^/run/amastan/keycloak-broker/test-[0-9]{1,12}\.json$`),
}

// ValidKeycloakBrokerRequest: the single argument of a broker verb.
func ValidKeycloakBrokerRequest(verb, p string) bool {
	re, ok := keycloakBrokerPathRe[verb]
	return ok && re.MatchString(p) && path.Clean(p) == p
}

// updatePathRe confines privileged update args under /var/lib/amastan/update/ (no ..).
var updatePathRe = regexp.MustCompile(`^/var/lib/amastan/update/[a-zA-Z0-9._+/-]+$`)

// Who started an update or a rollback: the started_by of its Long task record. update-apply and
// update-rollback take it as an optional last argument from this fixed set, never free text: the
// host agent passes admin-ui (System › Updates), `amastan update` passes cli, and a direct run of
// amastan-priv (console / root shell) records console.
const (
	UpdateStartedByConsole = "console"
	UpdateStartedByCLI     = "cli"
	UpdateStartedByAdminUI = "admin-ui"
	updateStartedByFlag    = "--started-by="
)

var updateStartedBy = map[string]bool{
	UpdateStartedByConsole: true,
	UpdateStartedByCLI:     true,
	UpdateStartedByAdminUI: true,
}

// UpdateStartedByArg is the update-apply / update-rollback argument naming who started it.
func UpdateStartedByArg(who string) string { return updateStartedByFlag + who }

// ParseUpdateStartedBy reads the optional started-by argument that follows an update verb's
// fixed arguments: none means console; anything but one known value is refused.
func ParseUpdateStartedBy(rest []string) (string, error) {
	switch len(rest) {
	case 0:
		return UpdateStartedByConsole, nil
	case 1:
		who, ok := strings.CutPrefix(rest[0], updateStartedByFlag)
		if ok && updateStartedBy[who] {
			return who, nil
		}
	}
	return "", fmt.Errorf("priv: started-by must be one of --started-by=console|cli|admin-ui")
}

var stagingPathRe = regexp.MustCompile(`^(/run/amastan/[a-zA-Z0-9._/-]+|/tmp/amastan-test/[a-zA-Z0-9._/-]+)$`)

// validStagingPath: under /run/amastan or /tmp/amastan-test and already clean, so ".." (or
// "." and "//") cannot walk out of the staging directory (W1-D review P3-3).
func validStagingPath(p string) bool {
	return stagingPathRe.MatchString(p) && path.Clean(p) == p && !strings.Contains(p, "..")
}

var diskEnrolSteps = map[string]struct{}{
	"unlock-bootstrap": {}, "reencrypt": {}, "add-recovery": {}, "tpm-bind": {},
	"remove-bootstrap": {}, "finalize": {}, "verify-finalized": {},
}

var hostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var tzRe = regexp.MustCompile(`^[A-Za-z0-9_+\-/]+$`)
var hostRe = regexp.MustCompile(`^[A-Za-z0-9._:\-]+$`)
var keyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var userRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
var ipv4Re = regexp.MustCompile(`^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`)

var runtimeKeys = map[string]struct{}{
	"FAIL_MODE": {}, "START_POLICY": {}, "SWG_ADMIN_FQDN": {},
	"ADMIN_UI_SCHEME": {}, "CERT_INSPECTION": {},
	"SWG_MGMT_IP": {}, "SWG_DATA_IP": {}, "SWG_COMPOSE_CMD": {},
	"SWG_LICENSE_KEY_FILE": {}, "ENVIRONMENT": {}, "SWG_LAYOUT": {},
	"GOBLIN_LICENCE_MAX_SESSIONS": {},
	"SWG_DATA_DISK":               {}, "SWG_DATA_ROOT": {},
	"AMASTAN_COMMUNITY_MODULES": {}, "SWG_MODULES_ENABLED": {},
	"SWG_SSO_ENABLED": {},
	// W4-HW-a: Setup writes SWG_ML_DISABLED=1 when preflight blocks AI (Lite no-AI path).
	"SWG_ML_DISABLED": {},
	// F-109: break-glass for old agent bundles (amastan-priv runtime-set then stack-restart).
	"PILOT_HTTP_STRICT": {}, "PILOT_HTTP_VALVE_DEVICES": {},
	// W6R: the operator accepts an attached network outside the Envoy proxy guard's deny list
	// (scripts/runtime/envoy-entrypoint.sh). amastan-stack.service reads runtime.env as its
	// EnvironmentFile, so compose interpolates it into the Envoy services at the next start of the
	// appliance (the stack unit starts at boot; stack-restart is not on the SSH gate). On a release image
	// Amastan support sets it with the break-glass action envoy-accept-subnets (internal/support).
	"AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS": {},
}

// AdminNameClear is the admin-name-set argument that removes the Admin UI name.
const AdminNameClear = "-"

// Parse checks argv0 is a known verb and args match the grammar. No metacharacters.
func Parse(verb string, args []string) error {
	verb = strings.TrimSpace(verb)
	for _, a := range append([]string{verb}, args...) {
		if strings.ContainsAny(a, ";|&$`\n\r") {
			return fmt.Errorf("priv: illegal characters")
		}
		for _, r := range a {
			if unicode.IsControl(r) {
				return fmt.Errorf("priv: illegal characters")
			}
		}
	}
	switch verb {
	case VerbSetHostname:
		if len(args) != 1 || !hostnameRe.MatchString(args[0]) {
			return fmt.Errorf("priv: set-hostname needs one hostname")
		}
	case VerbSetTimezone:
		if len(args) != 1 || !tzRe.MatchString(args[0]) {
			return fmt.Errorf("priv: set-timezone needs one zone")
		}
	case VerbSetNTP:
		if len(args) < 1 {
			return fmt.Errorf("priv: set-ntp needs at least one host")
		}
		for _, h := range args {
			if !hostRe.MatchString(h) {
				return fmt.Errorf("priv: bad ntp host")
			}
		}
	case VerbRuntimeSet:
		if len(args) != 1 {
			return fmt.Errorf("priv: runtime-set KEY=VALUE")
		}
		k, v, ok := strings.Cut(args[0], "=")
		if !ok || !keyRe.MatchString(k) {
			return fmt.Errorf("priv: runtime-set KEY=VALUE")
		}
		if _, allowed := runtimeKeys[k]; !allowed {
			return fmt.Errorf("priv: runtime key %s not allowed", k)
		}
		// Empty values are refused for every key except SWG_ML_DISABLED, where an
		// explicit empty clears a prior AI-off (W4-HW-a round 4), and
		// AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS, where it clears the accepted list (W6R).
		// Their value checks below still refuse a blank-only value.
		if strings.TrimSpace(v) == "" && k != "SWG_ML_DISABLED" && k != "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS" {
			return fmt.Errorf("priv: empty value")
		}
		if err := ValidateRuntimeValue(k, v); err != nil {
			return err
		}
	case VerbNetplanWrite, VerbNetplanApply, VerbNetplanRollback:
		if len(args) != 1 || !pathRe.MatchString(args[0]) {
			return fmt.Errorf("priv: netplan path must be under /etc/netplan or /tmp/amastan-test")
		}
	case VerbProbeGateway:
		if len(args) != 1 || !ipv4Re.MatchString(args[0]) {
			return fmt.Errorf("priv: probe-gateway needs IPv4")
		}
		if args[0] == "0.0.0.0" || strings.HasPrefix(args[0], "127.") {
			return fmt.Errorf("priv: probe-gateway refuses loopback and unspecified")
		}
	case VerbUserEnsure:
		if len(args) != 1 || !userRe.MatchString(args[0]) {
			return fmt.Errorf("priv: user-ensure needs a username")
		}
	case VerbDiskEnrolStep:
		if len(args) != 1 {
			return fmt.Errorf("priv: disk-enrol-step needs one step name")
		}
		if _, ok := diskEnrolSteps[args[0]]; !ok {
			return fmt.Errorf("priv: unknown disk enrol step")
		}
	case VerbDiskStatus:
		if len(args) != 0 {
			return fmt.Errorf("priv: disk-status takes no arguments")
		}
	case VerbMarkDiskEncryptionRequired:
		if len(args) != 0 {
			return fmt.Errorf("priv: mark-disk-encryption-required takes no arguments")
		}
	case VerbApplyRollback:
		if len(args) != 0 {
			return fmt.Errorf("priv: apply-rollback takes no arguments")
		}
	case VerbStackDotenvInstall:
		if len(args) != 1 || !validStagingPath(args[0]) {
			return fmt.Errorf("priv: stack-dotenv-install needs staging path under /run/amastan")
		}
	case VerbStackDotenvMergeMissing:
		if len(args) != 0 {
			return fmt.Errorf("priv: stack-dotenv-merge-missing takes no arguments")
		}
	case VerbGoblinRenderEnv, VerbGoblinInstallFirewall:
		if len(args) != 0 {
			return fmt.Errorf("priv: %s takes no arguments", verb)
		}
	case VerbSetupFinish:
		if len(args) != 0 {
			return fmt.Errorf("priv: setup-finish takes no arguments")
		}
	case VerbConsolePasswordInstall:
		if len(args) != 1 || !validStagingPath(args[0]) {
			return fmt.Errorf("priv: console-password-install needs staging path under /run/amastan")
		}
	case VerbAdminNameSet:
		if len(args) != 1 || (args[0] != AdminNameClear && !stackenv.ValidAdminName(args[0])) {
			return fmt.Errorf("priv: admin-name-set needs a host name (swg, swg.example.com) or - to clear it")
		}
	case VerbStackRestart:
		if len(args) != 0 {
			return fmt.Errorf("priv: stack-restart takes no arguments")
		}
	case VerbHostFirewallApply:
		if len(args) != 0 {
			return fmt.Errorf("priv: host-firewall-apply takes no arguments")
		}
	case VerbGrubPasswordInstall:
		if len(args) != 1 || !validStagingPath(args[0]) {
			return fmt.Errorf("priv: grub-password-install needs staging path under /run/amastan")
		}
	case VerbChangeMgmtAddress, VerbChangeDataAddress:
		if len(args) != 1 {
			return fmt.Errorf("priv: %s needs one IPv4 CIDR (e.g. 192.0.2.10/24)", verb)
		}
		if err := ValidatePlaneAddressCIDR(args[0]); err != nil {
			return fmt.Errorf("priv: %s: %w", verb, err)
		}
	case VerbGrowRoot:
		if len(args) != 0 {
			return fmt.Errorf("priv: grow-root takes no arguments")
		}
	case VerbDataDiskEnrol:
		if len(args) != 1 {
			return fmt.Errorf("priv: data-disk-enrol needs one /dev/… path")
		}
		if err := datadisk.ValidateShape(args[0]); err != nil {
			return fmt.Errorf("priv: data-disk-enrol: %w", err)
		}
	case VerbUpdateStage:
		if len(args) != 1 || !validUpdatePath(args[0]) {
			return fmt.Errorf("priv: %s needs one path under /var/lib/amastan/update/", verb)
		}
	case VerbUpdateApply:
		if len(args) < 1 || len(args) > 2 || !validUpdatePath(args[0]) {
			return fmt.Errorf("priv: %s needs one path under /var/lib/amastan/update/ [--started-by=cli|admin-ui]", verb)
		}
		if _, err := ParseUpdateStartedBy(args[1:]); err != nil {
			return err
		}
	case VerbUpdateRollback:
		if _, err := ParseUpdateStartedBy(args); err != nil {
			return fmt.Errorf("priv: %s takes no arguments but [--started-by=cli|admin-ui]", verb)
		}
	case VerbUpdateBootRecover:
		if len(args) != 0 {
			return fmt.Errorf("priv: %s takes no arguments", verb)
		}
	case VerbMetricsPush:
		if len(args) != 1 || (args[0] != "start" && args[0] != "reload" && args[0] != "stop") {
			return fmt.Errorf("priv: metrics-push needs start, reload or stop")
		}
	case VerbOwnMonitoring:
		if len(args) != 1 || (args[0] != "on" && args[0] != "off") {
			return fmt.Errorf("priv: own-monitoring needs on or off")
		}
	case VerbKeycloakBrokerApply, VerbKeycloakBrokerTest:
		if len(args) != 1 || !ValidKeycloakBrokerRequest(verb, args[0]) {
			return fmt.Errorf("priv: %s needs one staged request file under /run/amastan/keycloak-broker/", verb)
		}
	default:
		return fmt.Errorf("priv: unknown verb %q", verb)
	}
	return nil
}

func validUpdatePath(p string) bool {
	if !updatePathRe.MatchString(p) {
		return false
	}
	if path.Clean(p) != p || strings.Contains(p, "..") {
		return false
	}
	return true
}

// ValidatePlaneAddressCIDR is Setup's plane-address rule for post-Setup changes (F-110).
func ValidatePlaneAddressCIDR(cidr string) error {
	s := strings.TrimSpace(cidr)
	if s == "" {
		return fmt.Errorf("address is required")
	}
	host, rest, ok := strings.Cut(s, "/")
	if !ok || rest == "" {
		return fmt.Errorf("address needs /prefix, e.g. %s/24", s)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("address must be IPv4 CIDR")
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("do not bind a plane on 0.0.0.0")
	}
	if ip.IsLoopback() {
		return fmt.Errorf("loopback is not a plane address")
	}
	var bits int
	if _, err := fmt.Sscanf(rest, "%d", &bits); err != nil || bits < 1 || bits > 32 {
		return fmt.Errorf("address must look like 192.168.1.10/24")
	}
	return nil
}
