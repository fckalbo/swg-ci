//go:build !windows && !linux

package network

import (
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// errProxyUnsupported: off Windows and Linux (macOS and the rest) the agent sets no proxy; with no
// hook, Apply returned nil as if it had (W7-LINUX R2). Observe reports "none", so proxy_ok stays false.
var errProxyUnsupported = &pin.Refusal{
	Code:   "network:unsupported_os",
	Reason: "this agent does not set the proxy on this system",
}

func platformProxyHooks() (
	applyPAC func(pacFile string, lock bool) error,
	applyDirect func(net domain.NetworkPolicy) error,
	read func() (mode, pacURL string, err error),
) {
	return func(string, bool) error { return errProxyUnsupported },
		func(domain.NetworkPolicy) error { return errProxyUnsupported },
		func() (string, string, error) { return "none", "", nil }
}
