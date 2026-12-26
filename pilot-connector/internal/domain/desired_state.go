package domain

import "encoding/json"

// DesiredState is the versioned appliance → agent control-plane contract.
type DesiredState struct {
	Version                  int64  `json:"version"`
	ETag                     string `json:"etag,omitempty"`
	ControlPlaneURL          string `json:"control_plane_url,omitempty"`
	ControlPlaneURLSignature string `json:"control_plane_url_signature,omitempty"`
	// ControlPlaneURLSignatureV2 is the F-115/F-130 form (v2 kind + counter/host/port).
	// Old agents ignore it; new agents verify it when present.
	ControlPlaneURLSignatureV2 string `json:"control_plane_url_signature_v2,omitempty"`
	// ControlPlaneCounter / ControlPlaneIssuedAt: covered by signature_v2 (F-115).
	ControlPlaneCounter  int64           `json:"control_plane_counter,omitempty"`
	ControlPlaneIssuedAt string          `json:"control_plane_issued_at,omitempty"`
	Identity             IdentityPolicy  `json:"identity"`
	Network              NetworkPolicy   `json:"network"`
	Trust                TrustPolicy     `json:"trust"`
	DNS                  DNSPolicy       `json:"dns"`
	Firewall             FirewallPolicy  `json:"firewall,omitempty"`
	Browser              BrowserPolicy   `json:"browser"`
	Software             SoftwarePolicy  `json:"software,omitempty"`
	DLP                  DLPPolicy       `json:"dlp"`
	Telemetry            TelemetryPolicy `json:"telemetry"`
	// RBILaunch is a one-shot Kasm URL when CONNECT fail-closed (Edge hides 403 HTML).
	RBILaunch *RBILaunch `json:"rbi_launch,omitempty"`
	// Activity is the endpoint activity sensor's block (W7 AS-4, contract v1), kept as it came:
	// internal/activity parses it and reads off on anything it does not fully understand.
	Activity json.RawMessage `json:"activity,omitempty"`
}

// FirewallPolicy is soft anti-bypass via Windows Firewall (no kernel driver).
// When Enabled, outbound TCP 80/443 is limited to Network.GatewayHost (plus
// control-plane ports), and DNS/53 only to ApprovedDNS (or dns.resolver_host).
type FirewallPolicy struct {
	Enabled     bool     `json:"enabled"`
	ApprovedDNS []string `json:"approved_dns,omitempty"`
}

// RBILaunch asks the agent to open an isolated browser session once.
type RBILaunch struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	DestHost string `json:"dest_host,omitempty"`
}

type IdentityPolicy struct {
	TenantID string   `json:"tenant_id"`
	Profile  string   `json:"profile"`
	ADGroups []string `json:"ad_groups,omitempty"`
}

type NetworkPolicy struct {
	ProxyMode       string   `json:"proxy_mode"` // pac | system | direct | none
	PACURL          string   `json:"pac_url,omitempty"`
	PACContent      string   `json:"pac_content,omitempty"`
	GatewayHost     string   `json:"gateway_host,omitempty"`
	HTTPPort        int      `json:"http_port,omitempty"`
	HTTPSPort       int      `json:"https_port,omitempty"`
	Bypass          []string `json:"bypass,omitempty"`
	LockUserChanges bool     `json:"lock_user_changes"`
}

type TrustPolicy struct {
	CAFingerprint string `json:"ca_fingerprint,omitempty"` // sha256:...
	CACertPEM     string `json:"ca_cert_pem,omitempty"`
	// InterceptionCAPEM is the TLS-bump / MITM CA for the OS/browser trust store when
	// CAs are split (W4-CA / Q9). Empty on legacy single-CA boxes. The :8443 pin stays CACertPEM.
	InterceptionCAPEM string `json:"interception_ca_pem,omitempty"`
	// Signature is the legacy box-key signature (v1 kind, PF11-compatible). An unsigned CA is refused.
	Signature string `json:"signature,omitempty"`
	// SignatureV2 is the F-115 form (v2 kind + counter/issued_at). Old agents ignore it.
	SignatureV2 string `json:"signature_v2,omitempty"`
	// Counter and IssuedAt are covered by SignatureV2 only.
	Counter  int64  `json:"counter,omitempty"`
	IssuedAt string `json:"issued_at,omitempty"`
	// NextCA is present only while the appliance has a new CA staged (W2-PF11/W2-PF15): trust it
	// in addition to the pinned CA for :8443, until a leaf it issued is seen.
	NextCA *NextCAPolicy `json:"next_ca,omitempty"`
}

// NextCAPolicy is the staged CA, signed by the box key with its own kind
// (swg-agent-trust-next-v1), so it can never stand for an order to trust instead.
// Optional InterceptionCAPEM covers the staged interception CA on the same channel (W4-CA).
type NextCAPolicy struct {
	CACertPEM string `json:"ca_cert_pem"`
	// CASHA256 is a convenience (not signed): the agent recomputes it from the PEM before use.
	CASHA256 string `json:"ca_sha256,omitempty"`
	// InterceptionCAPEM is the staged interception CA (OS/browser store), same staging channel.
	InterceptionCAPEM string `json:"interception_ca_pem,omitempty"`
	Signature         string `json:"signature,omitempty"`
	SignatureV2       string `json:"signature_v2,omitempty"`
	Counter           int64  `json:"counter,omitempty"`
	IssuedAt          string `json:"issued_at,omitempty"`
}

type DNSPolicy struct {
	Mode                   string `json:"mode"` // nrpt | adapter | none
	ForceApplianceResolver bool   `json:"force_appliance_resolver"`
	ResolverHost           string `json:"resolver_host,omitempty"`
}

type BrowserPolicy struct {
	Edge    map[string]any `json:"edge,omitempty"`
	Chrome  map[string]any `json:"chrome,omitempty"`
	Firefox map[string]any `json:"firefox,omitempty"`
	Brave   map[string]any `json:"brave,omitempty"`
}

type SoftwarePolicy struct {
	Browsers  []SoftwareBrowser `json:"browsers,omitempty"`
	Available []SoftwareBrowser `json:"available,omitempty"`
}

type SoftwareBrowser struct {
	ID      string   `json:"id"`
	Version string   `json:"version"`
	SHA256  string   `json:"sha256"`
	URL     string   `json:"url"`
	Args    []string `json:"args,omitempty"`
	// Signature is the legacy box-key signature (v1 kind). SignatureV2 is the F-115 form.
	Signature   string `json:"signature,omitempty"`
	SignatureV2 string `json:"signature_v2,omitempty"`
	// Counter and IssuedAt are covered by SignatureV2 and SignatureV3.
	Counter  int64  `json:"counter,omitempty"`
	IssuedAt string `json:"issued_at,omitempty"`
	// W7 row 14: the platform the row is for (windows/msi or linux/deb, and the CPU architecture)
	// and the OS-bound signature over it. Each agent rebuilds that signature with its OWN
	// platform; these fields only let it refuse a row for another one before the download.
	OS          string `json:"os,omitempty"`
	Format      string `json:"format,omitempty"`
	Arch        string `json:"arch,omitempty"`
	SignatureV3 string `json:"signature_v3,omitempty"`
}

type InstalledBrowser struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

type DLPPolicy struct {
	Visibility bool           `json:"visibility"`
	Enforce    bool           `json:"enforce"`
	SyncRoots  []string       `json:"sync_roots,omitempty"`
	Matrix     map[string]any `json:"matrix,omitempty"`
	// Channels: per-channel mode audit|warn|block|block_override|off (Day-1 optional).
	Channels map[string]string `json:"channels,omitempty"`
}

type TelemetryPolicy struct {
	IntervalSec int      `json:"interval_sec"`
	Levels      []string `json:"levels,omitempty"`
}

// ObservedState is what the agent sees on the endpoint after Observe().
type ObservedState struct {
	ProxyMode     string
	PACURL        string
	CATrusted     bool
	CAFingerprint string
	NextCASHA256  string // the next CA the pin holds during a rotation, "" for none
	// InterceptionCAFingerprint is the live interception (TLS bump) CA this PC installed and still
	// trusts (CertFingerprintSHA256 format), "" for none.
	InterceptionCAFingerprint string
	DNSMode                   string
	FirewallFingerprint       string // empty = no Amastan WFAS rules; else hash of last applied policy
	BrowserOK                 bool
	DLPSpoolDepth             int
	AppliedVersion            int64
	InstalledBrowsers         []InstalledBrowser

	// DLPSpoolQuarantined counts spooled DLP records kept aside because they could not be opened.
	DLPSpoolQuarantined int
	// DLPSpoolQuarantineDropped counts quarantined records dropped (quarantine full or unwritable).
	DLPSpoolQuarantineDropped int
}

// Diff describes actions needed to reach DesiredState.
type Diff struct {
	Actions []Action
	Drift   []string
}

// ActionType identifies an idempotent reconcile action.
type ActionType string

const (
	ActionApplyProxy      ActionType = "ApplyProxy"
	ActionInstallCA       ActionType = "InstallCA"
	ActionApplyDNS        ActionType = "ApplyDNS"
	ActionApplyFirewall   ActionType = "ApplyFirewall"
	ActionApplyBrowser    ActionType = "ApplyBrowser"
	ActionInstallSoftware ActionType = "InstallSoftware"
	ActionFlushDLP        ActionType = "FlushDLP"
	ActionReportHealth    ActionType = "ReportHealth"
	ActionNoop            ActionType = "Noop"
	// ActionRefuseUnsigned journals unsigned sections that were not taken (see Refused).
	ActionRefuseUnsigned ActionType = "RefuseUnsigned"
)

// Action is a single reconcile command.
type Action struct {
	ID   string
	Type ActionType
	Meta map[string]string
}

// ActionResult is persisted in the local action journal.
type ActionResult struct {
	ActionID  string
	Type      ActionType
	OK        bool
	Error     string
	Before    string
	After     string
	Timestamp string
}

// TelemetrySummary is sent on heartbeat / desired-state ack.
type TelemetrySummary struct {
	AppliedVersion          int64              `json:"applied_version"`
	ProxyOK                 bool               `json:"proxy_ok"`
	CAOK                    bool               `json:"ca_ok"`
	CAFingerprint           string             `json:"ca_fingerprint,omitempty"`
	DNSOK                   bool               `json:"dns_ok"`
	BrowserOK               bool               `json:"browser_ok"`
	DLPSpoolDepth           int                `json:"dlp_spool_depth"`
	LastDrift               string             `json:"last_drift,omitempty"`
	DriftCount              int                `json:"drift_count"`
	InstalledBrowsers       []InstalledBrowser `json:"installed_browsers,omitempty"`
	Hostname                string             `json:"hostname,omitempty"`
	OSUser                  string             `json:"os_user,omitempty"`
	ControlPlaneURLRejected bool               `json:"control_plane_url_rejected,omitempty"`
	// AppliancePin is "pinned" or "missing". Without a pin the agent refuses CA and package
	// changes, and the appliance shows the PC as needing an agent update (F-002).
	AppliancePin string `json:"appliance_pin,omitempty"`
	// PinnedCASHA256 is the CA the agent verifies :8443 against, NextCASHA256 the box-signed next
	// CA it holds during a rotation (lowercase hex SHA-256 of the DER). Sent only by a pinned agent;
	// the appliance counts PCs that have not received a staged CA (W2-PF11).
	PinnedCASHA256 string `json:"pinned_ca_sha256,omitempty"`
	NextCASHA256   string `json:"next_ca_sha256,omitempty"`
	// Refused lists what was refused this tick: a CA, package or control address the pinned box
	// key did not sign ("ca:unsigned", "software:chrome:bad_signature"), and unsigned sections
	// that did not arrive over the pinned HTTPS channel ("network:unauthenticated", "dns:no_pin").
	Refused []string `json:"refused,omitempty"`
	// DLPSpoolQuarantined counts spooled DLP records the agent could not open (key of a token that
	// is gone, damaged bytes). They are kept on the PC, never deleted (AG-01).
	DLPSpoolQuarantined int `json:"dlp_spool_quarantined"`
	// DLPSpoolQuarantineDropped counts quarantined records dropped: the oldest when the 5 MiB
	// quarantine was full, or new ones that could not be written (full disk).
	DLPSpoolQuarantineDropped int `json:"dlp_spool_quarantine_dropped"`
	// ActivityState is the endpoint activity sensor's state (off, armed, notice_pending,
	// collecting), always sent. SessionUsers lists this PC's interactive users, only while the
	// appliance's activity block is on, so the appliance can say which of them are enabled.
	// ActivitySensor counts what the sensor lost or deleted (W7 AS-4, contract v1).
	ActivityState  string          `json:"activity_state"`
	SessionUsers   []SessionUser   `json:"session_users,omitempty"`
	ActivitySensor *ActivitySensor `json:"activity_sensor,omitempty"`
}
