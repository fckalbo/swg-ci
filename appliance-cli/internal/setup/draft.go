package setup

import (
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// Draft holds in-memory wizard answers for steps 1–13 (nothing is written to disk in slice D-7).
// Passwords stay on this struct for validation only — they must not be serialised into answers.yaml (D-8).
type Draft struct {
	Hardware Hardware
	Lang     ui.Lang
	Pack     PackID
	Layout   Layout
	// Edition is the preset from /etc/amastan/edition ("" on development images).
	// When set, Pack is fixed to it and the Pack screen is skipped.
	Edition    edition.Edition
	EULASha256 string
	EULAAccept bool
	EULAAtEnd  bool
	LicenceKey string

	Network   NetworkDraft
	Identity  IdentityDraft
	Accounts  AccountsDraft
	Certs     CertsDraft
	Storage   StorageDraft
	Directory DirectoryDraft
	Alerts    AlertsDraft
	Traffic   TrafficDraft
	Probe     ProbeResult
	Preflight PreflightReport
}

type NetworkDraft struct {
	Mode            string // linked | isolated
	MgmtNIC         string
	DataNIC         string
	MgmtAddr        string // CIDR or empty when DHCP
	DataAddr        string
	MgmtDHCP        bool
	DataDHCP        bool
	Gateway         string
	DNS             []string
	VLAN            string // legacy single VLAN (answers.network.vlan); prefer per-role fields
	MgmtVLAN        string // 1–4094 as decimal text, or empty
	DataVLAN        string
	MgmtMTU         string // 1280–9000 as decimal text, or empty
	DataMTU         string
	MgmtMAC         string
	DataMAC         string
	MgmtBondMode    string // active-backup | 802.3ad
	MgmtBondMembers []string
	DataBondMode    string
	DataBondMembers []string
	InternetVia     string // direct | proxy
	ProxyURL        string
	ProxyUser       string // username only — no password field
}

type IdentityDraft struct {
	Hostname  string
	AdminFQDN string
	Timezone  string
	NTP       []string
}

type AccountsDraft struct {
	AdminUser       string
	AlertEmail      string
	ConsoleUser     string
	AdminPassword   string // in-memory only
	ConsolePassword string // in-memory only
	SSHKeyOnly      bool
	SSHPubKey       string
}

type CertsDraft struct {
	Inspection string // generate | import | off
	AdminUI    string // ca-issued | import
}

type StorageDraft struct {
	DataDisk            string
	RetentionDays       int    // answers.yaml retention_days: refused by validation (set in Admin UI › Settings › Retention)
	RetentionCapPercent int    // answers.yaml retention_disk_percent: refused by validation (no disk-size cap exists)
	BackupType          string // local | nfs | smb | s3
	BackupPath          string
	Schedule            string
	Keep                int
	DiskEncAck          bool // operator confirmed recovery code (G1)
}

type DirectoryDraft struct {
	Skipped    bool
	URL        string
	BaseDN     string
	BindUser   string
	AdminGroup string
}

type AlertsDraft struct {
	Skipped    bool
	SMTPHost   string
	Recipients string
	SIEMTarget string
}

type TrafficDraft struct {
	Agent         bool
	ExplicitProxy bool
	Inspection    bool
	NeverInspect  []string
	FailMode      string // open | closed
	StartPolicy   string // monitor_7d | recommended | strict
	SSHMgmtOnly   bool
	RemoteSupport bool
	Updates       string // offline | online
}

// Step index constants (0-based, match ui.SetupSteps).
const (
	StepWelcome      = 0
	StepLanguage     = 1
	StepPack         = 2
	StepAgreement    = 3
	StepLicence      = 4
	StepNetwork      = 5
	StepNameTime     = 6
	StepAccounts     = 7
	StepCertificates = 8
	StepStorage      = 9
	StepDirectory    = 10
	StepAlerts       = 11
	StepTraffic      = 12
	StepReview       = 13
	StepDone         = 14
)

// LastImplementedStep is the highest interactive step before the post-apply done screen.
const LastImplementedStep = StepReview

const DefaultConsoleUser = "amastan"
