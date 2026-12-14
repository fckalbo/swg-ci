package osuser

import "strings"

// LookupInteractive is the interactive console-session account (not SYSTEM).
// Tests replace this on non-Windows.
var LookupInteractive = lookupInteractive

// Interactive returns DOMAIN\user or user for the console session, or "".
func Interactive() string {
	return strings.TrimSpace(LookupInteractive())
}
