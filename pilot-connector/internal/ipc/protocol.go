package ipc

import "encoding/json"

// DefaultPipeName is the Windows named pipe for service ↔ tray/cli.
const DefaultPipeName = `\\.\pipe\swg-agent`

// Message is a JSON-RPC-ish frame over the named pipe.
type Message struct {
	Type string          `json:"type"`
	ID   string          `json:"id,omitempty"`
	Body json.RawMessage `json:"body,omitempty"`
}

// Message type constants.
const (
	TypePing             = "ping"
	TypePong             = "pong"
	TypeHealthGet        = "health.get"
	TypeHealth           = "health"
	TypeDLPEvent         = "dlp.event"        // tray/session → service
	TypeDLPJustifyReq    = "dlp.justify.req"  // service → tray
	TypeDLPJustifyResp   = "dlp.justify.resp" // tray → service
	TypeDLPInlineReq     = "dlp.inline.req"   // swgflt_um → service (W8+)
	TypeDLPInlineResp    = "dlp.inline.resp"  // service → swgflt_um
	TypeProxyApplyUser   = "proxy.apply.user" // service asks tray to set HKCU PAC
	TypeStatus           = "status"
	TypeError            = "error"
	TypeSoftwareGet      = "software.get"
	TypeSoftware         = "software"
	TypeSoftwareInstall  = "software.install"
	TypeSoftwareJobGet   = "software.job.get"
	TypeSoftwareProgress = "software.progress"
)

// HealthBody is returned for tray tooltips and CLI status.
type HealthBody struct {
	DeviceID        string `json:"device_id"`
	Server          string `json:"server"`
	ProxyOK         bool   `json:"proxy_ok"`
	CAOK            bool   `json:"ca_ok"`
	DNSOK           bool   `json:"dns_ok"`
	BrowserOK       bool   `json:"browser_ok"`
	DLPSpoolDepth   int    `json:"dlp_spool_depth"`
	LastDrift       string `json:"last_drift,omitempty"`
	Overall         string `json:"overall,omitempty"`
	LastHeartbeat   string `json:"last_heartbeat,omitempty"`
	HeartbeatSource string `json:"heartbeat_source,omitempty"`

	// DLPSpoolQuarantined: spooled DLP records the agent could not open, kept on the PC (AG-01).
	DLPSpoolQuarantined int `json:"dlp_spool_quarantined"`
	// DLPSpoolQuarantineDropped: quarantined records dropped (quarantine full or unwritable).
	DLPSpoolQuarantineDropped int `json:"dlp_spool_quarantine_dropped"`
}

// JustifyReq asks the tray to prompt the user.
type JustifyReq struct {
	CorrelationID string `json:"correlation_id"`
	Path          string `json:"path,omitempty"`
	DestClass     string `json:"dest_class,omitempty"`
	PolicyAction  string `json:"policy_action,omitempty"`
	Message       string `json:"message,omitempty"`
}

// JustifyResp is the user reply.
type JustifyResp struct {
	CorrelationID string `json:"correlation_id"`
	Justification string `json:"justification,omitempty"`
	Approved      bool   `json:"approved"`
	Method        string `json:"method,omitempty"` // "auto_unattended" until a real dialog exists
}

// InlineReq is a minifilter pre-write intent from swgflt_um (see native/swgflt/PROTOCOL.md).
type InlineReq struct {
	CorrelationID string `json:"correlation_id"`
	Path          string `json:"path,omitempty"`
	DestClass     string `json:"dest_class,omitempty"`
	Action        string `json:"action,omitempty"`
	PID           int    `json:"pid,omitempty"`
}

// InlineResp is the agent decision for swgflt_um.
// W8: always verdict=allow while DLP_ENDPOINT_KERNEL_USB / SWG_KERNEL_USB claim is gated.
type InlineResp struct {
	CorrelationID string `json:"correlation_id"`
	Verdict       string `json:"verdict"` // allow | deny
	PolicyAction  string `json:"policy_action,omitempty"`
	Note          string `json:"note,omitempty"`
}

const JustifyMethodAutoUnattended = "auto_unattended"

// UnattendedJustify is the honest reply when the tray has no justify dialog.
// Admin must not render this as a user-typed quote.
func UnattendedJustify(correlationID string) JustifyResp {
	return JustifyResp{
		CorrelationID: correlationID,
		Approved:      false,
		Method:        JustifyMethodAutoUnattended,
	}
}

// SoftwareBody is the appliance catalog plus what this PC has installed.
type SoftwareBody struct {
	Available []SoftwareRow `json:"available"`
	Assigned  []SoftwareRow `json:"assigned"`
	Installed []SoftwareRow `json:"installed"`
}

// SoftwareRow is one allowlisted browser package or inventory line.
type SoftwareRow struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	URL     string `json:"url,omitempty"`
}

// SoftwareInstallBody asks the service to request + reconcile one package.
type SoftwareInstallBody struct {
	ID string `json:"id"`
}

// SoftwareJob is one appliance MSI download/install the dashboard can poll.
type SoftwareJob struct {
	ID      string `json:"id"`
	Phase   string `json:"phase"`
	Percent int    `json:"percent"`
	Bytes   int64  `json:"bytes,omitempty"`
	Total   int64  `json:"total,omitempty"`
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// ProxyApplyBody is the explicit HKCU proxy payload. Tray must not invent a gateway.
type ProxyApplyBody struct {
	ProxyMode     string `json:"proxy_mode"`
	PACPath       string `json:"pac_path"`
	DirectGateway string `json:"direct_gateway"`
	Bypass        string `json:"bypass"`
}
