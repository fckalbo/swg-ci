//go:build lab

package transport

import (
	"log"
	"os"
)

// AppliancePinned reports whether the agent has recorded an appliance pin (F-002).
// App sets this at startup; when nil, skip-verify is allowed if the env requests it.
var AppliancePinned func() bool

// InsecureSkipVerifyRequested is true when PILOT_INSECURE_SKIP_VERIFY=1 and the agent is not pinned.
// Lab builds only (go build -tags lab). Shipped builds ignore the env (F-128).
func InsecureSkipVerifyRequested() bool {
	if os.Getenv("PILOT_INSECURE_SKIP_VERIFY") != "1" {
		return false
	}
	pinned := AppliancePinned != nil && AppliancePinned()
	if pinned {
		log.Printf("swg-agent PILOT_INSECURE_SKIP_VERIFY ignored because the appliance is pinned")
		return false
	}
	return true
}
