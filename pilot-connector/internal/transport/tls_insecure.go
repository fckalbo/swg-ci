//go:build !lab

package transport

import (
	"log"
	"os"
)

// AppliancePinned reports whether the agent has recorded an appliance pin (F-002).
// App sets this at startup; kept for API compatibility with lab builds.
var AppliancePinned func() bool

// InsecureSkipVerifyRequested is always false in a shipped build (F-128).
// PILOT_INSECURE_SKIP_VERIFY is ignored; a lab build (go build -tags lab) honours it.
func InsecureSkipVerifyRequested() bool {
	if os.Getenv("PILOT_INSECURE_SKIP_VERIFY") == "1" {
		log.Printf("swg-agent PILOT_INSECURE_SKIP_VERIFY ignored (not a lab build)")
	}
	return false
}
