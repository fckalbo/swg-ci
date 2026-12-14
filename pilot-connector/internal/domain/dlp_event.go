package domain

// DLPEvent mirrors endpoint visibility events posted to /pilot/dlp/events.
type DLPEvent struct {
	CorrelationID string `json:"correlation_id,omitempty"`
	Path          string `json:"path"`
	FileName      string `json:"file_name,omitempty"`
	FileHash      string `json:"file_hash,omitempty"`
	FileSize      int64  `json:"file_size,omitempty"`
	Mime          string `json:"mime,omitempty"`
	DestClass     string `json:"dest_class"`
	DestLabel     string `json:"dest_label,omitempty"`
	Action        string `json:"action"`
	OccurredAt    string `json:"occurred_at,omitempty"`
	LocalUser     string `json:"local_user,omitempty"`
	Label         string `json:"label,omitempty"`
	Justification string `json:"justification,omitempty"`
	// Provenance (Day-1 agent → sidecar extra / future schema).
	ProcessName string `json:"process_name,omitempty"`
	ProcessID   int    `json:"process_id,omitempty"`
	SessionID   int    `json:"session_id,omitempty"`
	ContentHit  string `json:"content_hit,omitempty"` // local SIT signal, e.g. pci_pan
}

// DLPDecision is one entry from POST /pilot/dlp/events response decisions[].
type DLPDecision struct {
	CorrelationID    string         `json:"correlation_id"`
	Verdict          string         `json:"verdict"`       // allow | block
	PolicyAction     string         `json:"policy_action"` // allow|log|justify|block|encrypt
	SensitivityClass string         `json:"sensitivity_class,omitempty"`
	Severity         string         `json:"severity,omitempty"`
	Signals          []string       `json:"signals,omitempty"`
	Encrypt          map[string]any `json:"encrypt,omitempty"`
	Watermark        map[string]any `json:"watermark,omitempty"`
}

// DLPEventsResponse is the full control-plane response (must not drop decisions).
type DLPEventsResponse struct {
	Accepted  int           `json:"accepted"`
	Decisions []DLPDecision `json:"decisions"`
}

// DLPDecisionOutcome is one local enforce result posted to /pilot/dlp/decision-outcomes.
type DLPDecisionOutcome struct {
	CorrelationID string `json:"correlation_id"`
	LocalAction   string `json:"local_action"`
	Inline        bool   `json:"inline,omitempty"`
	Error         string `json:"error,omitempty"`
}

// DestClass constants for endpoint channels.
const (
	DestUSB          = "usb"
	DestNetworkShare = "network_share"
	DestSyncFolder   = "sync_folder"
	DestBurn         = "burn"
	DestPrint        = "print"
	DestClipboard    = "clipboard"
	DestOther        = "other"
)
