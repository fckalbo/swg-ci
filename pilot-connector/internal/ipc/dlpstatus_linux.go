//go:build linux

package ipc

// TypeDLPChannelStatus (session helper → service, Linux only): the status of a DLP channel that
// only the user's session can watch (the X11 clipboard, W7-LINUX L5). The service registers it
// with RegisterPeerHandler, so the report is tied to the sender's kernel uid.
const TypeDLPChannelStatus = "dlp.channel.status"

// DLPChannelStatus is its body: channel "dlp_clipboard", status "on", "unsupported_<reason>" or
// "error_<reason>".
type DLPChannelStatus struct {
	Channel string `json:"channel"`
	Status  string `json:"status"`
}
