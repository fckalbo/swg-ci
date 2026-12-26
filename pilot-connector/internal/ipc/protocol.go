package ipc

import "encoding/json"

// DefaultPipeName is the Windows named pipe for service ↔ tray/cli.
const DefaultPipeName = `\\.\pipe\swg-agent`

// Message is a JSON-RPC-ish frame over the named pipe.
type Message struct {
	Type string          `json:"type"`
	ID   string          `json:"id,omitempty"`
	Body json.RawMessage `json:"body,omitempty"`

	// Client is the Windows session of the process at the other end of the pipe, as the server
	// measured it (ServeClient). Never on the wire and never taken from a message: nil when the
	// server could not measure it (and on the Linux socket, which has no tray).
	Client *ClientSession `json:"-"`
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

	// W7 AS-7. The service takes the session of both from the pipe client's process, never from
	// the body: a hint from the tray is checked, not obeyed.
	TypeTrayHello         = "tray.hello"          // tray → service: this connection is its session's tray
	TypeActivityNoticeAck = "activity.notice.ack" // tray → service: ActivityNoticeAck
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

	// Activity is the endpoint activity record as it applies to the asking client's own session
	// (W7 AS-7), never another session's. Absent when the server could not measure that session.
	Activity *ActivityHealth `json:"activity,omitempty"`
	// DLPChannels: the session channels the DLP policy has on. The tray runs its clipboard and
	// print watchers only while theirs is on (W10 A30). Every channel is off until an
	// authenticated answer from the appliance.
	DLPChannels *DLPChannels `json:"dlp_channels,omitempty"`
}

// ActivityHealth is what one session's tray is told about the activity record. PCState is seen
// from that session: "off" (the record is off), "armed" (on for this PC but not for the person
// signed in to this session), "on" (on for this person) or "expired" (no authenticated answer for
// 24 hours: nothing new is recorded). Notice is the current notice while the state is "on";
// NoticePending says it still waits for this session's ack.
type ActivityHealth struct {
	PCState       string          `json:"pc_state"`
	Collecting    bool            `json:"collecting"`
	Notice        *ActivityNotice `json:"notice,omitempty"`
	NoticePending bool            `json:"notice_pending"`
}

// ActivityNotice is the employee notice the tray shows (founder D15).
type ActivityNotice struct {
	Version       int    `json:"version"`
	Contact       string `json:"contact"`
	Lang          string `json:"lang"`
	RetentionDays int    `json:"retention_days"`
}

// ActivityNoticeAck says the tray showed notice Version. It names no session: the service uses
// the pipe client's.
type ActivityNoticeAck struct {
	Version int `json:"version"`
}

// DLPChannels are the DLP policy's session channels the tray watches.
type DLPChannels struct {
	Clipboard bool `json:"clipboard"`
	Print     bool `json:"print"`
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
