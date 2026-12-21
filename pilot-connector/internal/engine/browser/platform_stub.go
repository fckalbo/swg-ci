//go:build !windows && !linux

package browser

import (
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// errBrowserUnsupported: off Windows and Linux (macOS and the rest) the agent writes no browser
// policy. Observe said ok although none was written (W7-LINUX R2).
var errBrowserUnsupported = &pin.Refusal{
	Code:   "browser:unsupported_os",
	Reason: "this agent does not write browser policy on this system",
}

func platformBrowserHooks() (
	apply func(browser domain.BrowserPolicy) error,
	observe func() (ok bool, err error),
) {
	return func(domain.BrowserPolicy) error { return errBrowserUnsupported },
		func() (bool, error) { return false, nil }
}
