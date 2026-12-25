package setup

import (
	"fmt"
	"net"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

var hostnameRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// msgRetentionDaysInSettings refuses answers.yaml retention_days: Setup wrote RETENTION_DAYS to
// runtime.env but nothing on the appliance read it. Age retention is set in the Admin UI.
const msgRetentionDaysInSettings = "retention_days is not set in Setup: set how many days to keep activity, logs and evidence in Admin UI › Settings › Retention; remove this line"

// msgRetentionCapUnsupported refuses answers.yaml retention_disk_percent (W4-HW-d follow-up):
// Setup offered "keep logs/activity within X% of the disk" but nothing on the appliance enforced it.
const msgRetentionCapUnsupported = "retention_disk_percent is not available: old data is removed by age only, not by disk size; remove this line"

// StepIssue is a validation message for one field (no secrets in text).
type StepIssue struct {
	Field   string
	Level   string // ok, warn, error
	Message string
}

// ValidateStep returns issues for the current step before advancing (UI only — no apply).
func ValidateStep(step int, d Draft) []StepIssue {
	switch step {
	case StepWelcome:
		return preflightAVXIssues(d)
	case StepLanguage:
		if d.Lang != ui.LangEN && d.Lang != ui.LangFR {
			return []StepIssue{{Field: "lang", Level: "error", Message: "choose English or Français"}}
		}
	case StepPack:
		var issues []StepIssue
		if _, ok := PackByID(d.Pack); !ok {
			issues = append(issues, StepIssue{Field: "pack", Level: "error", Message: "choose a pack"})
		}
		if fit := presetFitIssue(d); len(fit) > 0 {
			issues = append(issues, fit...)
		}
		issues = append(issues, preflightAVXIssues(d)...)
		return issues
	case StepAgreement:
		var issues []StepIssue
		if !d.EULAAtEnd {
			issues = append(issues, StepIssue{Field: "eula", Level: "error", Message: "scroll to the end of the agreement"})
		}
		if !d.EULAAccept {
			issues = append(issues, StepIssue{Field: "eula", Level: "error", Message: "accept the agreement to continue"})
		}
		return issues
	case StepLicence:
		if IsCommunityPack(d.Pack) {
			return nil
		}
		key := strings.TrimSpace(d.LicenceKey)
		if key == "" {
			return []StepIssue{{
				Field:   "licence",
				Level:   "error",
				Message: fmt.Sprintf("a licence key is required for %s", displayPackIDName(d.Pack)),
			}}
		}
		if err := ValidateLicenceTokenShape(key); err != nil {
			return []StepIssue{{Field: "licence", Level: "error", Message: err.Error()}}
		}
	case StepNetwork:
		return validateNetwork(d)
	case StepNameTime:
		return validateIdentity(d.Identity)
	case StepAccounts:
		return validateAccounts(d.Accounts)
	case StepCertificates:
		return validateCerts(d.Certs)
	case StepStorage:
		return validateStorage(d.Storage, d.Pack)
	case StepDirectory:
		return validateDirectory(d.Directory)
	case StepAlerts:
		return validateAlerts(d.Alerts)
	case StepTraffic:
		return validateTraffic(d.Traffic)
	case StepReview:
		return nil
	}
	return nil
}

// CanAdvanceStep includes view-only checks such as password confirmation.
func CanAdvanceStep(step int, d Draft, vs ViewState) bool {
	for _, i := range StepIssuesForView(step, d, vs) {
		if i.Level == "error" {
			return false
		}
	}
	return true
}

// CanAdvance is true when no error-level issues remain (warnings are allowed).
func CanAdvance(step int, d Draft) bool {
	for _, i := range ValidateStep(step, d) {
		if i.Level == "error" {
			return false
		}
	}
	return true
}

// ValidateLicenceTokenShape checks SWG-LIC-v2 structure without verifying crypto.
func ValidateLicenceTokenShape(token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return fmt.Errorf("licence key is empty")
	}
	const prefix = "SWG-LIC-v2."
	if !strings.HasPrefix(token, prefix) {
		return fmt.Errorf("licence key must start with SWG-LIC-v2")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return fmt.Errorf("licence key format is invalid")
	}
	for _, p := range parts[1:] {
		if p == "" {
			return fmt.Errorf("licence key format is invalid")
		}
	}
	return nil
}

// StepIssuesForView adds view-only checks (password confirm, etc.).
func StepIssuesForView(step int, d Draft, vs ViewState) []StepIssue {
	issues := ValidateStep(step, d)
	if step == StepAccounts {
		issues = append(issues, validateAccountsWithConfirm(d.Accounts, vs.AdminPw2, vs.ConsolePw2)...)
	}
	return issues
}

func validateNetwork(d Draft) []StepIssue {
	n := d.Network
	var issues []StepIssue
	if n.MgmtDHCP || n.DataDHCP {
		issues = append(issues, StepIssue{Field: "dhcp", Level: "error", Message: "DHCP is not supported yet; enter a static address"})
		return issues
	}
	mode := strings.ToLower(strings.TrimSpace(n.Mode))
	if mode != "linked" && mode != "isolated" {
		issues = append(issues, StepIssue{Field: "mode", Level: "error", Message: "network mode must be linked or isolated"})
		return issues
	}
	nics := d.Hardware.NICs
	if len(nics) == 0 && d.Hardware.NICCount > 0 {
		// names unknown — still enforce count for Isolated
	}
	issues = append(issues, validateVLANField("mgmt_vlan", n.MgmtVLAN)...)
	issues = append(issues, validateVLANField("data_vlan", n.DataVLAN)...)
	if legacy := strings.TrimSpace(n.VLAN); legacy != "" && strings.TrimSpace(n.MgmtVLAN) == "" && strings.TrimSpace(n.DataVLAN) == "" {
		issues = append(issues, validateVLANField("vlan", legacy)...)
	}
	issues = append(issues, validateMTUField("mgmt_mtu", n.MgmtMTU)...)
	issues = append(issues, validateMTUField("data_mtu", n.DataMTU)...)
	issues = append(issues, validateBond("mgmt_bond", n.MgmtBondMode, n.MgmtBondMembers)...)
	issues = append(issues, validateBond("data_bond", n.DataBondMode, n.DataBondMembers)...)
	if share := sharedBondMembers(n.MgmtBondMembers, n.DataBondMembers); len(share) > 0 {
		issues = append(issues, StepIssue{Field: "bond", Level: "error", Message: "management and data roles must not share a bond member"})
	}
	if mode == "isolated" {
		phys := d.Hardware.PhysicalNICCount
		if phys == 0 {
			phys = d.Hardware.NICCount
		}
		// Two VLANs or one bond are not two physical NICs.
		if phys < 2 {
			issues = append(issues, StepIssue{Field: "mode", Level: "error", Message: "Isolated needs two NICs"})
		}
		if strings.TrimSpace(n.MgmtNIC) == "" || strings.TrimSpace(n.DataNIC) == "" {
			issues = append(issues, StepIssue{Field: "nic", Level: "error", Message: "Isolated needs distinct management and data NICs"})
		} else if n.MgmtNIC == n.DataNIC {
			issues = append(issues, StepIssue{Field: "nic", Level: "error", Message: "Isolated needs two distinct NICs"})
		}
		// Explicit refusals for configurations that look like two planes on one L2 device.
		if samePhysicalRole(n) {
			issues = append(issues, StepIssue{Field: "nic", Level: "error", Message: "Isolated needs two distinct physical NICs (two VLANs or one bond are not enough)"})
		}
	}
	if err := rejectUnspecified(n.MgmtAddr); err != nil {
		issues = append(issues, StepIssue{Field: "mgmt", Level: "error", Message: err.Error()})
	}
	if err := rejectUnspecified(n.DataAddr); err != nil {
		issues = append(issues, StepIssue{Field: "data", Level: "error", Message: err.Error()})
	}
	if mode == "isolated" {
		if sameHost(n.MgmtAddr, n.DataAddr) {
			issues = append(issues, StepIssue{Field: "addr", Level: "error", Message: "management and data addresses must differ"})
		}
	}
	if strings.TrimSpace(n.MgmtAddr) == "" {
		issues = append(issues, StepIssue{Field: "mgmt", Level: "error", Message: "management address is required"})
	} else if err := parseIPv4CIDR(n.MgmtAddr); err != nil {
		issues = append(issues, StepIssue{Field: "mgmt", Level: "error", Message: cidrHint("Mgmt address", n.MgmtAddr)})
	}
	if strings.TrimSpace(n.DataAddr) == "" {
		issues = append(issues, StepIssue{Field: "data", Level: "error", Message: "data address is required"})
	} else if err := parseIPv4CIDR(n.DataAddr); err != nil {
		issues = append(issues, StepIssue{Field: "data", Level: "error", Message: cidrHint("Data address", n.DataAddr)})
	}
	if gw := strings.TrimSpace(n.Gateway); gw != "" {
		if ip := net.ParseIP(gw); ip == nil || ip.To4() == nil || ip.IsUnspecified() {
			issues = append(issues, StepIssue{Field: "gateway", Level: "error", Message: "gateway must be an IPv4 address"})
		} else if parseIPv4CIDR(n.MgmtAddr) != nil {
			// The management address error already says what to fix.
		} else if err := gatewayInSubnet(gw, n.MgmtAddr, false); err != nil {
			issues = append(issues, StepIssue{Field: "gateway", Level: "error", Message: err.Error()})
		}
	}
	// F-104: isolated mode with the only default route on the management side — warn.
	if mode == "isolated" && strings.TrimSpace(n.Gateway) != "" && parseIPv4CIDR(n.MgmtAddr) == nil {
		if err := gatewayInSubnet(strings.TrimSpace(n.Gateway), n.MgmtAddr, false); err == nil {
			// Gateway sits in the management subnet; data has no default route of its own.
			issues = append(issues, StepIssue{
				Field:   "gateway",
				Level:   "warn",
				Message: "isolated mode: the only default route is on the management side — if that link is down the proxy has no internet route; give the data plane its own route or keep management up",
			})
		}
	}
	via := strings.ToLower(strings.TrimSpace(n.InternetVia))
	if via != "direct" && via != "proxy" {
		issues = append(issues, StepIssue{Field: "internet", Level: "error", Message: "internet must be direct or proxy"})
	}
	if via == "proxy" && strings.TrimSpace(n.ProxyURL) == "" {
		issues = append(issues, StepIssue{Field: "proxy", Level: "error", Message: "proxy URL is required when internet is via proxy"})
	}
	if d.Probe.Ran {
		if !d.Probe.PingOK || !d.Probe.DNSOK {
			issues = append(issues, StepIssue{Field: "probe", Level: "warn", Message: "network checks did not all succeed — press Ctrl+A to acknowledge and continue"})
		} else if !d.Probe.UpdatesOffline && !d.Probe.UpdateOK {
			issues = append(issues, StepIssue{Field: "probe", Level: "warn", Message: "update check failed — press Ctrl+A to acknowledge and continue"})
		}
	}
	return issues
}

func validateIdentity(id IdentityDraft) []StepIssue {
	var issues []StepIssue
	host := strings.TrimSpace(id.Hostname)
	if host == "" || !hostnameRE.MatchString(host) {
		issues = append(issues, StepIssue{Field: "hostname", Level: "error", Message: "hostname must be a single DNS label"})
	}
	// The Admin UI name is optional: without one the Admin UI, its certificate and
	// Keycloak use the management IP (compose/admin-ui-https.yml falls back to
	// SWG_MGMT_IP). Many sites have no DNS record for the appliance.
	if fqdn := strings.TrimSpace(id.AdminFQDN); fqdn != "" && !stackenv.ValidAdminName(fqdn) {
		issues = append(issues, StepIssue{Field: "fqdn", Level: "error", Message: "Admin UI name must look like swg or swg.example.com, or be left empty to use the management IP"})
	}
	if strings.TrimSpace(id.Timezone) == "" {
		issues = append(issues, StepIssue{Field: "tz", Level: "error", Message: "time zone is required"})
	} else if err := ValidateTimezone(id.Timezone); err != nil {
		issues = append(issues, StepIssue{Field: "tz", Level: "error", Message: err.Error()})
	}
	if len(id.NTP) == 0 || strings.TrimSpace(id.NTP[0]) == "" {
		issues = append(issues, StepIssue{Field: "ntp", Level: "warn", Message: "no NTP server — clock may drift"})
	}
	return issues
}

func validateAccounts(a AccountsDraft) []StepIssue {
	var issues []StepIssue
	user := strings.TrimSpace(a.AdminUser)
	if user == "" {
		issues = append(issues, StepIssue{Field: "admin", Level: "error", Message: "Admin UI user is required"})
	} else if strings.EqualFold(user, "admin") {
		issues = append(issues, StepIssue{Field: "admin", Level: "error", Message: "Admin UI user cannot be admin"})
	}
	console := strings.TrimSpace(a.ConsoleUser)
	if console == "" {
		console = DefaultConsoleUser
	}
	if console != DefaultConsoleUser {
		issues = append(issues, StepIssue{Field: "console", Level: "error", Message: "console/SSH user must be amastan"})
	}
	if user != "" && strings.EqualFold(user, console) {
		issues = append(issues, StepIssue{Field: "admin", Level: "error", Message: "Admin UI user must differ from the console user"})
	}
	if _, err := mail.ParseAddress(strings.TrimSpace(a.AlertEmail)); err != nil {
		issues = append(issues, StepIssue{Field: "email", Level: "error", Message: "alert email is not a valid address"})
	}
	if a.AdminPassword == "" {
		issues = append(issues, StepIssue{Field: "admin_pw", Level: "error", Message: "Admin UI password is required"})
	} else if err := ValidateConsolePassword(a.AdminPassword, user); err != nil {
		issues = append(issues, StepIssue{Field: "admin_pw", Level: "error", Message: err.Error()})
	}
	if a.ConsolePassword == "" {
		issues = append(issues, StepIssue{Field: "console_pw", Level: "error", Message: "console password is required"})
	} else if err := ValidateConsolePassword(a.ConsolePassword, console); err != nil {
		issues = append(issues, StepIssue{Field: "console_pw", Level: "error", Message: err.Error()})
	}
	if a.AdminPassword != "" && a.ConsolePassword != "" && a.AdminPassword == a.ConsolePassword {
		issues = append(issues, StepIssue{Field: "password", Level: "error", Message: "Admin UI and console passwords must differ"})
	}
	return issues
}

func validateCerts(c CertsDraft) []StepIssue {
	var issues []StepIssue
	switch strings.ToLower(strings.TrimSpace(c.Inspection)) {
	case "generate", "import", "off":
	default:
		issues = append(issues, StepIssue{Field: "inspection", Level: "error", Message: "inspection must be generate, import, or off"})
	}
	switch strings.ToLower(strings.TrimSpace(c.AdminUI)) {
	case "ca-issued", "import":
	case "self-signed":
		issues = append(issues, StepIssue{Field: "admin_ui", Level: "error", Message: "Admin UI cert must be ca-issued or import"})
	default:
		issues = append(issues, StepIssue{Field: "admin_ui", Level: "error", Message: "Admin UI cert must be ca-issued or import"})
	}
	return issues
}

func validateStorage(s StorageDraft, pack PackID) []StepIssue {
	var issues []StepIssue
	disk := strings.TrimSpace(s.DataDisk)
	if disk == "" {
		issues = append(issues, StepIssue{Field: "disk", Level: "error", Message: "choose a data disk or none"})
	} else if disk == "none" {
		if !PackAllowsNoDataDisk(pack) {
			issues = append(issues, StepIssue{Field: "disk", Level: "error", Message: "this pack requires a separate data disk"})
		}
	} else if !strings.HasPrefix(disk, "/dev/") {
		issues = append(issues, StepIssue{Field: "disk", Level: "error", Message: "data disk must be /dev/... or none"})
	}
	if s.RetentionDays != 0 {
		issues = append(issues, StepIssue{Field: "retention", Level: "error", Message: msgRetentionDaysInSettings})
	}
	if s.RetentionCapPercent != 0 {
		// Nothing on the appliance enforces a disk-size cap: refuse it rather than accept a
		// setting that does nothing. Old data is removed by age only.
		issues = append(issues, StepIssue{Field: "retention_cap", Level: "error", Message: msgRetentionCapUnsupported})
	}
	switch strings.ToLower(strings.TrimSpace(s.BackupType)) {
	case "local", "nfs", "smb", "s3":
	default:
		issues = append(issues, StepIssue{Field: "backup", Level: "error", Message: "backup target must be local, nfs, smb or s3"})
	}
	if s.Keep < 1 {
		issues = append(issues, StepIssue{Field: "keep", Level: "error", Message: "keep at least one backup"})
	}
	if !s.DiskEncAck {
		issues = append(issues, StepIssue{Field: "disk_enc", Level: "error", Message: "confirm disk recovery code (press e on this step)"})
	} else {
		if !diskEnrolmentComplete() {
			issues = append(issues, StepIssue{Field: "disk_enc", Level: "error", Message: "disk_encryption_acknowledged set but enrolment is not complete"})
		}
	}
	return issues
}

// diskEnrolmentComplete reports whether disk encryption enrolment finished:
// /var/lib/amastan/disk-encryption.json (diskencrypt.StateRelPath) records the
// finalize step and setup_done (diskencrypt.MarkSetupDone at finalize).
func diskEnrolmentComplete() bool {
	stateRoot := ""
	if diskencrypt.TestOverridesActive() {
		stateRoot = diskencrypt.TestEnvValue("AMASTAN_DISK_ENCRYPT_ROOT")
	}
	st, err := diskencrypt.LoadState(stateRoot)
	return err == nil && st.StepDone(diskencrypt.StepFinalize) && st.SetupDone
}

func validateDirectory(d DirectoryDraft) []StepIssue {
	if d.Skipped {
		return nil
	}
	var issues []StepIssue
	u := strings.TrimSpace(d.URL)
	if !strings.HasPrefix(strings.ToLower(u), "ldap://") && !strings.HasPrefix(strings.ToLower(u), "ldaps://") {
		issues = append(issues, StepIssue{Field: "url", Level: "error", Message: "directory URL must be ldap:// or ldaps://"})
	}
	// BaseDN is not collected/applied by Setup (FullApply only derives SSO on/off from URL).
	return issues
}

func validateAlerts(a AlertsDraft) []StepIssue {
	if a.Skipped {
		return nil
	}
	// SMTP host and SIEM target are not collected/applied by Setup — skip is the only gate.
	return nil
}

func validateTraffic(t TrafficDraft) []StepIssue {
	var issues []StepIssue
	if !t.Agent && !t.ExplicitProxy {
		issues = append(issues, StepIssue{Field: "path", Level: "error", Message: "choose Windows agent and/or explicit proxy"})
	}
	if strings.TrimSpace(t.FailMode) == "" {
		issues = append(issues, StepIssue{Field: "fail", Level: "error", Message: "choose a gateway fail mode (closed recommended)"})
	}
	switch strings.ToLower(strings.TrimSpace(t.FailMode)) {
	case "open", "closed", "monitor_7d":
	case "":
	default:
		issues = append(issues, StepIssue{Field: "fail", Level: "error", Message: "fail mode must be open, closed, or monitor_7d"})
	}
	switch strings.ToLower(strings.TrimSpace(t.StartPolicy)) {
	case "monitor_7d", "recommended", "strict":
	default:
		issues = append(issues, StepIssue{Field: "policy", Level: "error", Message: "starting policy must be monitor_7d, recommended or strict"})
	}
	switch strings.ToLower(strings.TrimSpace(t.Updates)) {
	case "offline", "online":
	default:
		issues = append(issues, StepIssue{Field: "updates", Level: "error", Message: "updates must be offline or online"})
	}
	return issues
}

func parseIPv4CIDR(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return fmt.Errorf("empty")
	}
	ip, _, err := net.ParseCIDR(s)
	if err != nil || ip == nil || ip.To4() == nil {
		return fmt.Errorf("not ipv4 cidr")
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("unspecified")
	}
	return nil
}

func rejectUnspecified(cidr string) error {
	s := strings.TrimSpace(cidr)
	if s == "" {
		return nil
	}
	host, _, _ := strings.Cut(s, "/")
	ip := net.ParseIP(host)
	if ip != nil && ip.IsUnspecified() {
		return fmt.Errorf("do not bind a plane on 0.0.0.0")
	}
	return nil
}

func gatewayInSubnet(gw, cidr string, dhcp bool) error {
	if dhcp || strings.TrimSpace(cidr) == "" {
		return nil
	}
	_, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return fmt.Errorf("gateway subnet check failed")
	}
	ip := net.ParseIP(gw)
	if ip == nil || !network.Contains(ip) {
		return fmt.Errorf("gateway must be in the mgmt subnet %s", network.String())
	}
	return nil
}

// cidrHint explains an address that is not IPv4 CIDR; the usual mistake is a
// missing prefix length (r1.0.1 said only "must be IPv4 CIDR").
func cidrHint(what, value string) string {
	v := strings.TrimSpace(value)
	if ip := net.ParseIP(v); ip != nil && ip.To4() != nil && !strings.Contains(v, "/") {
		return fmt.Sprintf("%s needs /prefix, e.g. %s/24", what, v)
	}
	return what + " must look like 192.168.1.10/24"
}

func sameHost(a, b string) bool {
	ha, _, _ := strings.Cut(strings.TrimSpace(a), "/")
	hb, _, _ := strings.Cut(strings.TrimSpace(b), "/")
	return ha != "" && ha == hb
}

func preflightAVXIssues(d Draft) []StepIssue {
	if OfferAIParts(d) {
		return nil
	}
	// Zero preflight (never run): do not invent a block on every welcome screen.
	if !d.Preflight.AIBlocked && !d.Preflight.HasAVX && d.Preflight.AIBlockMessage == "" && len(d.Preflight.Issues) == 0 {
		return nil
	}
	msg := AIPartsBlockMessage(d)
	if msg == "" {
		return nil
	}
	return []StepIssue{{Field: "avx", Level: "warn", Message: msg}}
}

func validateVLANField(field, raw string) []StepIssue {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 4094 {
		return []StepIssue{{Field: field, Level: "error", Message: "VLAN id must be between 1 and 4094"}}
	}
	return nil
}

func validateMTUField(field, raw string) []StepIssue {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1280 || n > 9000 {
		return []StepIssue{{Field: field, Level: "error", Message: "MTU must be between 1280 and 9000"}}
	}
	return nil
}

func validateBond(field, mode string, members []string) []StepIssue {
	mode = strings.TrimSpace(mode)
	var cleaned []string
	for _, m := range members {
		if m = strings.TrimSpace(m); m != "" {
			cleaned = append(cleaned, m)
		}
	}
	if mode == "" && len(cleaned) == 0 {
		return nil
	}
	var issues []StepIssue
	switch mode {
	case "active-backup", "802.3ad":
	default:
		issues = append(issues, StepIssue{Field: field, Level: "error", Message: "bond mode must be active-backup or 802.3ad"})
	}
	if len(cleaned) < 2 {
		issues = append(issues, StepIssue{Field: field, Level: "error", Message: "a bond needs at least two member NICs"})
	}
	return issues
}

func sharedBondMembers(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	set := map[string]bool{}
	for _, m := range a {
		m = strings.TrimSpace(m)
		if m != "" {
			set[m] = true
		}
	}
	var share []string
	for _, m := range b {
		m = strings.TrimSpace(m)
		if m != "" && set[m] {
			share = append(share, m)
		}
	}
	return share
}

// samePhysicalRole is true when Isolated planes collapse onto one L2 device
// (same NIC with VLANs, or shared physical members across any mix of plain NIC / bond / VLAN).
func samePhysicalRole(n NetworkDraft) bool {
	if strings.TrimSpace(n.MgmtNIC) != "" && n.MgmtNIC == n.DataNIC {
		return true
	}
	mgmt := rolePhysicalMembers(n.MgmtNIC, n.MgmtBondMode, n.MgmtBondMembers)
	data := rolePhysicalMembers(n.DataNIC, n.DataBondMode, n.DataBondMembers)
	return len(sharedBondMembers(mgmt, data)) > 0
}

// rolePhysicalMembers lists the underlying physical NICs for a role.
// A bond uses its members; a plain NIC (with or without VLAN) is itself.
func rolePhysicalMembers(nic, bondMode string, bondMembers []string) []string {
	var members []string
	for _, m := range bondMembers {
		if m = strings.TrimSpace(m); m != "" {
			members = append(members, m)
		}
	}
	if strings.TrimSpace(bondMode) != "" || len(members) > 0 {
		return members
	}
	if nic = strings.TrimSpace(nic); nic != "" {
		return []string{nic}
	}
	return nil
}

// PasswordStrength returns 0 empty, 1 weak, 2 ok, 3 strong. Never logs the secret.
func PasswordStrength(pw string) int {
	if pw == "" {
		return 0
	}
	var lower, upper, digit, other bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	classes := 0
	for _, ok := range []bool{lower, upper, digit, other} {
		if ok {
			classes++
		}
	}
	switch {
	case len(pw) < 8:
		return 1
	case len(pw) >= 12 && classes >= 3:
		return 3
	case len(pw) >= 10 && classes >= 2:
		return 2
	case classes >= 2:
		return 2
	default:
		return 1
	}
}
