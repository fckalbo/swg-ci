package setup

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// AnswerPaths holds password file paths (not stored in answers.yaml body).
type AnswerPaths struct {
	AdminPasswordFile   string
	ConsolePasswordFile string
}

// AnswersIgnoredNotice returns a one-line notice when answers.yaml held fields
// Setup no longer applies (never a silent apply claim).
func AnswersIgnoredNotice(f answers.File) string {
	var ignored []string
	if strings.TrimSpace(f.Alerts.SMTPHost) != "" {
		ignored = append(ignored, "alerts.smtp_host")
	}
	if strings.TrimSpace(f.Alerts.SIEMTarget) != "" {
		ignored = append(ignored, "alerts.siem_target")
	}
	if strings.TrimSpace(f.Directory.URL) != "" || strings.TrimSpace(f.Directory.BaseDN) != "" {
		// URL still drives SSO on/off; BaseDN and bind details are not applied by FullApply.
		if strings.TrimSpace(f.Directory.BaseDN) != "" {
			ignored = append(ignored, "directory.base_dn")
		}
	}
	if len(ignored) == 0 {
		return ""
	}
	return "note: ignored (not applied by Setup): " + strings.Join(ignored, ", ")
}

// DraftFromAnswers maps answers.File onto a Draft (starts from FreshDraft — no fixture passwords).
func DraftFromAnswers(f answers.File, hw Hardware) Draft {
	d := FreshDraft(hw, ui.ParseLang(f.Lang))
	d.Pack = PackID(f.Pack)
	d.Layout = Layout(f.Layout)
	d.EULASha256 = f.EULA.SHA256
	d.EULAAccept = f.EULA.SHA256 != "" || f.EULA.AcceptedAt != ""
	d.EULAAtEnd = d.EULAAccept
	d.LicenceKey = ""
	d.Network = NetworkDraft{
		Mode:        f.Network.Mode,
		MgmtNIC:     f.Network.Management.NIC,
		DataNIC:     f.Network.Data.NIC,
		MgmtAddr:    f.Network.Management.Address,
		DataAddr:    f.Network.Data.Address,
		MgmtDHCP:    f.Network.Management.DHCP,
		DataDHCP:    f.Network.Data.DHCP,
		Gateway:     firstNonEmpty(f.Network.Management.Gateway, f.Network.Data.Gateway),
		DNS:         f.Network.DNS,
		VLAN:        f.Network.VLAN,
		MgmtVLAN:    vlanString(f.Network.Management.VLAN),
		DataVLAN:    vlanString(f.Network.Data.VLAN),
		MgmtMTU:     mtuString(f.Network.Management.MTU),
		DataMTU:     mtuString(f.Network.Data.MTU),
		MgmtMAC:     f.Network.Management.MAC,
		DataMAC:     f.Network.Data.MAC,
		InternetVia: f.Network.Internet.Via,
		ProxyURL:    f.Network.Internet.URL,
		ProxyUser:   f.Network.Internet.AuthUser,
	}
	if f.Network.Management.Bond != nil {
		d.Network.MgmtBondMode = f.Network.Management.Bond.Mode
		d.Network.MgmtBondMembers = append([]string{}, f.Network.Management.Bond.Members...)
		if name := strings.TrimSpace(f.Network.Management.Bond.Name); name != "" {
			d.Network.MgmtNIC = name
		}
	}
	if f.Network.Data.Bond != nil {
		d.Network.DataBondMode = f.Network.Data.Bond.Mode
		d.Network.DataBondMembers = append([]string{}, f.Network.Data.Bond.Members...)
		if name := strings.TrimSpace(f.Network.Data.Bond.Name); name != "" {
			d.Network.DataNIC = name
		}
	}
	if d.Network.MgmtVLAN == "" && d.Network.DataVLAN == "" && strings.TrimSpace(f.Network.VLAN) != "" {
		d.Network.MgmtVLAN = strings.TrimSpace(f.Network.VLAN)
	}
	d.Identity = IdentityDraft{
		Hostname:  f.Identity.Hostname,
		AdminFQDN: f.Identity.AdminFQDN,
		Timezone:  f.Identity.Timezone,
		NTP:       f.Identity.NTP,
	}
	d.Accounts = AccountsDraft{
		AdminUser:   f.Accounts.AdminUser,
		AlertEmail:  f.Accounts.AlertEmail,
		ConsoleUser: f.Accounts.ConsoleUser,
		SSHKeyOnly:  f.Accounts.SSHKeyOnly,
		SSHPubKey:   f.Accounts.SSHPubKey,
	}
	d.Certs = CertsDraft{
		Inspection: f.Certificates.Inspection,
		AdminUI:    normalizeCertsAdminUI(f.Certificates.AdminUI),
	}
	d.Storage = StorageDraft{
		DataDisk:            f.Storage.DataDisk,
		RetentionDays:       f.Storage.RetentionDays,
		RetentionCapPercent: f.Storage.RetentionCapPercent,
		BackupType:          f.Storage.Backup.Type,
		BackupPath:          f.Storage.Backup.Path,
		Schedule:            f.Storage.Backup.Schedule,
		Keep:                f.Storage.Backup.Keep,
		DiskEncAck:          f.Storage.DiskEncAck,
	}
	d.Directory = DirectoryDraft{
		Skipped: f.Directory.Skipped, URL: f.Directory.URL, BaseDN: f.Directory.BaseDN,
		BindUser: f.Directory.BindUser, AdminGroup: f.Directory.AdminGroup,
	}
	// SMTP host and SIEM target are not applied by FullApply — keep skip/recipients only.
	// Answers-file values for smtp/siem are ignored with a one-line notice (see AnswersIgnoredNotice).
	d.Alerts = AlertsDraft{
		Skipped:    f.Alerts.Skipped,
		Recipients: f.Alerts.Recipients,
	}
	d.Traffic = TrafficDraft{
		Agent: f.Traffic.Agent, ExplicitProxy: f.Traffic.ExplicitProxy, Inspection: f.Traffic.Inspection,
		NeverInspect: f.Traffic.NeverInspect, FailMode: f.Traffic.FailMode, StartPolicy: f.Traffic.StartPolicy,
		SSHMgmtOnly: f.Traffic.SSHMgmtOnly, RemoteSupport: f.Traffic.RemoteSupport, Updates: f.Traffic.Updates,
	}
	d.Probe = LiveProbe{}.Check(d)
	if f.Network.Management.DHCP || f.Network.Data.DHCP {
		d.Network.MgmtDHCP = f.Network.Management.DHCP
		d.Network.DataDHCP = f.Network.Data.DHCP
	}
	return d
}

// ValidateAnswersNetworkFlags checks unsupported answers fields.
func ValidateAnswersNetworkFlags(f answers.File) []StepIssue {
	if f.Network.Management.DHCP || f.Network.Data.DHCP {
		return []StepIssue{{Field: "network.dhcp", Level: "error", Message: "DHCP is not supported yet; enter a static address"}}
	}
	return nil
}

// ApplyPasswordFiles loads secrets from paths into d (memory only). Returns cleanup to wipe secrets.
func ApplyPasswordFiles(d *Draft, paths AnswerPaths) (func(), error) {
	cleanup := func() {
		wipeString(&d.Accounts.AdminPassword)
		wipeString(&d.Accounts.ConsolePassword)
	}
	if paths.AdminPasswordFile == "" || paths.ConsolePasswordFile == "" {
		return cleanup, fmt.Errorf("admin_password_file and console_password_file are required for apply")
	}
	admin, err := LoadPasswordFile(paths.AdminPasswordFile)
	if err != nil {
		return cleanup, err
	}
	console, err := LoadPasswordFile(paths.ConsolePasswordFile)
	if err != nil {
		wipeString(&admin)
		return cleanup, err
	}
	d.Accounts.AdminPassword = admin
	d.Accounts.ConsolePassword = console
	return cleanup, nil
}

func validateAnswersDraft(d Draft, forApply bool) []StepIssue {
	if forApply {
		return CollectApplyIssues(d)
	}
	var out []StepIssue
	for _, step := range []int{
		StepLanguage, StepPack, StepAgreement, StepLicence,
		StepNetwork, StepNameTime, StepAccounts, StepCertificates,
		StepStorage, StepDirectory, StepAlerts, StepTraffic,
	} {
		for _, issue := range ValidateStep(step, d) {
			if issue.Level == "error" {
				if step == StepAccounts && (issue.Field == "admin_pw" || issue.Field == "console_pw") {
					continue
				}
				out = append(out, issue)
			}
		}
	}
	return out
}

func formatAnswerIssues(issues []StepIssue) string {
	if len(issues) == 0 {
		return "answers.yaml: valid (nothing applied)"
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("answers.yaml: %d error(s)\n", len(issues)))
	for _, i := range issues {
		b.WriteString(fmt.Sprintf("  %s: %s\n", i.Field, i.Message))
	}
	return b.String()
}

func DesiredFromDraft(d Draft) plan.Desired {
	des := plan.Desired{
		Hostname: d.Identity.Hostname, Timezone: d.Identity.Timezone, NTP: d.Identity.NTP,
		AdminFQDN: d.Identity.AdminFQDN, AdminUser: d.Accounts.AdminUser, ConsoleUser: d.Accounts.ConsoleUser,
		Inspection: d.Certs.Inspection, AdminUICert: d.Certs.AdminUI,
		DataDisk: normalizeDataDisk(d.Storage.DataDisk), RetentionDays: d.Storage.RetentionDays,
		RetentionCapPercent: d.Storage.RetentionCapPercent,
		BackupType:          d.Storage.BackupType, BackupPath: d.Storage.BackupPath,
		NetMode: d.Network.Mode, MgmtNIC: d.Network.MgmtNIC, DataNIC: d.Network.DataNIC,
		MgmtAddr: d.Network.MgmtAddr, DataAddr: d.Network.DataAddr, Gateway: d.Network.Gateway,
		DNS:      d.Network.DNS,
		FailMode: d.Traffic.FailMode, StartPolicy: d.Traffic.StartPolicy,
		// LookupMAC stays false here: WriteNetworkStaging sets it on the production path
		// (fail closed when MAC cannot be read). Explicit MACs from the draft/answers win.
		MgmtMAC:         strings.TrimSpace(d.Network.MgmtMAC),
		DataMAC:         strings.TrimSpace(d.Network.DataMAC),
		MgmtVLAN:        parseOptionalInt(d.Network.MgmtVLAN),
		DataVLAN:        parseOptionalInt(d.Network.DataVLAN),
		MgmtMTU:         parseOptionalInt(d.Network.MgmtMTU),
		DataMTU:         parseOptionalInt(d.Network.DataMTU),
		MgmtBondMode:    strings.TrimSpace(d.Network.MgmtBondMode),
		MgmtBondMembers: append([]string{}, d.Network.MgmtBondMembers...),
		DataBondMode:    strings.TrimSpace(d.Network.DataBondMode),
		DataBondMembers: append([]string{}, d.Network.DataBondMembers...),
	}
	if des.MgmtVLAN == 0 && des.DataVLAN == 0 {
		des.MgmtVLAN = parseOptionalInt(d.Network.VLAN)
	}
	return des
}

func vlanString(v int) string {
	if v <= 0 {
		return ""
	}
	return strconv.Itoa(v)
}

func mtuString(v int) string {
	if v <= 0 {
		return ""
	}
	return strconv.Itoa(v)
}

func parseOptionalInt(s string) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func normalizeDataDisk(disk string) string {
	disk = strings.TrimSpace(disk)
	if disk == "none" {
		return "none"
	}
	return disk
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
