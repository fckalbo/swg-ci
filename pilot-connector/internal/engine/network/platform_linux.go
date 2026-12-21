//go:build linux

package network

import (
	"context"
	"log"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
)

// errProxyUnsupported refuses a PAC order by name: the frozen baseline is the direct proxy only, so
// the Linux agent never sets PAC (W7-LINUX P1a kept the code; L2 kept the refusal).
var errProxyUnsupported = &pin.Refusal{
	Code:   "network:unsupported_os",
	Reason: "the Linux agent sets the direct proxy only, never PAC",
}

func platformProxyHooks() (
	applyPAC func(pacFile string, lock bool) error,
	applyDirect func(net domain.NetworkPolicy) error,
	read func() (mode, pacURL string, err error),
) {
	return linuxProxyHooks(linuxpolicy.System())
}

// NewLinuxEnforcer is the network enforcer on h (W7-LINUX L2). The service uses NewEnforcer (the
// PC itself); tests pass a temporary root and a fake runner.
func NewLinuxEnforcer(h *linuxpolicy.Host) *Enforcer {
	e := &Enforcer{}
	e.ApplySystemProxy, e.ApplyDirectProxy, e.ReadSystemProxy = linuxProxyHooks(h)
	return e
}

// linuxProxyHooks: apply sets the machine-wide direct proxy to the gateway and port of the desired
// state (W7-LINUX L2, parity row 8); observe reads every place back and says "direct" only when
// every one is right, else "none", so a drift is applied again within the tick and proxy_ok stays
// false while any place is wrong.
func linuxProxyHooks(h *linuxpolicy.Host) (
	applyPAC func(pacFile string, lock bool) error,
	applyDirect func(net domain.NetworkPolicy) error,
	read func() (mode, pacURL string, err error),
) {
	return func(string, bool) error { return errProxyUnsupported },
		func(net domain.NetworkPolicy) error { return h.ApplyProxy(context.Background(), net) },
		func() (string, string, error) {
			ok, why := h.ProxyInPlace(context.Background())
			if ok {
				return "direct", "", nil
			}
			if len(why) > 0 && why[0] != "the proxy was never set on this PC" {
				log.Printf("swg-agent proxy not in place: %s", strings.Join(why, "; "))
			}
			return "none", "", nil
		}
}
