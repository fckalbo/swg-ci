package health

import (
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// The agent's overall health word: "overall" in the IPC health.get answer and in
// runtime-status.json. Both said "ok" whatever the checks found (W7-HEALTH-FAKE-OK); Overall is
// the one rule for both.
const (
	OverallOK       = "ok"       // every check passed and the appliance took a heartbeat recently
	OverallDegraded = "degraded" // proxy, CA, DNS or browser policy is not in place on this PC
	OverallStale    = "stale"    // the checks pass, but no heartbeat reached the appliance lately
	OverallUnknown  = "unknown"  // no check has run since the service started
)

// StaleAfter is how long without an accepted heartbeat before the word is "stale": three reconcile
// ticks (each sends one heartbeat), 135 s at the default 45 s, well inside the appliance's own
// unreachable alert (PILOT_UNREACHABLE_SECONDS, 900 s by default).
func StaleAfter(interval time.Duration) time.Duration {
	if interval <= 0 {
		interval = 45 * time.Second // Reconciler.Start's default
	}
	return 3 * interval
}

// Overall computes the word. checked is false until a reconcile tick of this service run has
// published its checks (s). lastHeartbeat is the RFC 3339 time of the last heartbeat the appliance
// accepted, "" for none. Order: unknown, then degraded (the PC is not protected, whatever the
// appliance knows), then stale (the appliance has not heard from the PC), then ok. A check that
// cannot say ok never reads as ok.
func Overall(s domain.TelemetrySummary, checked bool, lastHeartbeat string, now time.Time, staleAfter time.Duration) string {
	if !checked {
		return OverallUnknown
	}
	if !s.ProxyOK || !s.CAOK || !s.DNSOK || !s.BrowserOK {
		return OverallDegraded
	}
	hb, err := time.Parse(time.RFC3339, strings.TrimSpace(lastHeartbeat))
	if err != nil || now.Sub(hb) > staleAfter {
		return OverallStale
	}
	return OverallOK
}
