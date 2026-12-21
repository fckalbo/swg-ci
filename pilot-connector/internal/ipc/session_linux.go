//go:build linux

package ipc

// W7-LINUX L4: the Linux-only messages between the root service and the session helper
// (amastan-agent session), on top of the Windows pipe types. The service registers each inbound
// one with RegisterPeerHandler, so it learns the sender from SO_PEERCRED, never from the body.
const (
	TypeSessionHello   = "session.hello"    // helper -> service: what this session can show (SessionHello)
	TypeTrustNSSGet    = "trust.nss.get"    // helper -> service: send me the NSS order
	TypeTrustNSSOrder  = "trust.nss.order"  // service -> helper: ca.NSSOrder
	TypeTrustNSSReport = "trust.nss.report" // helper -> service: ca.NSSReport (filed under the peer uid)
	TypeRBIOpen        = "rbi.open"         // service -> helper: RBIOpen
	TypeRBIOpenResult  = "rbi.open.result"  // helper -> service: RBIOpenResult
)

// SessionCodePrefix starts every honesty code of the session area: "session:unsupported_<reason>".
const SessionCodePrefix = "session:unsupported_"

// SessionHello is what a session helper can do in its desktop session. Status is how the agent's
// status is shown: "status_window" (a status window and desktop notifications). There is no
// "tray" value in this build: no tray icon is drawn, so none is claimed.
type SessionHello struct {
	Version     int      `json:"version"`
	SessionType string   `json:"session_type,omitempty"` // x11, wayland, or "" (no display)
	Status      string   `json:"status"`
	TrayReason  string   `json:"tray_reason,omitempty"` // no_host, not_built
	Codes       []string `json:"codes,omitempty"`       // session:unsupported_<reason>
}

// RBIOpen asks the signed-in user's helper to open a safe-browsing (RBI) URL in that session.
type RBIOpen struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

// RBIOpenResult is the helper's answer: OK only when xdg-open ran and exited 0.
type RBIOpenResult struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}
