//go:build linux

package browser

import (
	"context"
	"log"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
)

func platformBrowserHooks() (
	apply func(browser domain.BrowserPolicy) error,
	observe func() (ok bool, err error),
) {
	return linuxBrowserHooks(linuxpolicy.System())
}

// NewLinuxEnforcer is the browser enforcer on h (W7-LINUX L2). The service uses NewEnforcer (the
// PC itself); tests pass a temporary root and a fake runner.
func NewLinuxEnforcer(h *linuxpolicy.Host) *Enforcer {
	e := &Enforcer{}
	e.ApplyHook, e.ObserveHook = linuxBrowserHooks(h)
	return e
}

// linuxBrowserHooks: apply writes the appliance's browser policies (DoH off) into every installed
// Chrome / Chromium / Firefox (deb and snap), Brave and Edge policy file, next to the proxy lock
// (parity row 21); observe is ok only when every file reads back (browser_ok was true with nothing
// written before P1a, gap P07).
func linuxBrowserHooks(h *linuxpolicy.Host) (
	apply func(browser domain.BrowserPolicy) error,
	observe func() (ok bool, err error),
) {
	return func(b domain.BrowserPolicy) error { return h.ApplyBrowser(context.Background(), b) },
		func() (bool, error) {
			ok, why := h.BrowserInPlace(context.Background())
			if !ok && len(why) > 0 && why[0] != "no browser policy was written on this PC" {
				log.Printf("swg-agent browser policy not in place: %s", strings.Join(why, "; "))
			}
			return ok, nil
		}
}
