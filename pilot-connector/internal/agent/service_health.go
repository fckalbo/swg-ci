package agent

import (
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// StaleServiceHeartbeat is how old the service's last successful heartbeat may be before the
// tray warns (the reconcile period is 45 s by default; this allows several missed ticks).
const StaleServiceHeartbeat = 10 * time.Minute

// ApplyServiceHealth folds what the agent service reports over the named pipe (health.get) into
// the tray snapshot built by Refresh (AG-08). Refresh alone only proves that the appliance answers
// the licence probe; the service is what applies the proxy. The fields relied on are the ones
// the service already sends in ipc.HealthBody: device_id (enrolled), proxy_ok, last_drift and
// last_heartbeat. "overall" is not read.
//
// The result is never better than the licence/CA state from Refresh.
func ApplyServiceHealth(snap Snapshot, h ipc.HealthBody, pipeErr error, now time.Time) Snapshot {
	snap.ServiceChecked = true
	if pipeErr != nil {
		snap.ServiceReachable = false
		return worsen(snap, HealthError, "Agent service not responding")
	}
	snap.ServiceReachable = true
	snap.ServiceProxyOK = h.ProxyOK
	snap.ServiceDrift = h.LastDrift
	if h.LastHeartbeat != "" {
		snap.LastHeartbeat = h.LastHeartbeat
	}

	switch {
	case h.DeviceID == "":
		return worsen(snap, HealthError, "Agent service reports this PC is not enrolled")
	case !h.ProxyOK:
		msg := "Web filtering not applied on this PC"
		if h.LastDrift != "" {
			msg += " (" + h.LastDrift + ")"
		}
		return worsen(snap, HealthError, msg)
	case h.LastDrift != "":
		return worsen(snap, HealthWarn, "Settings drift: "+h.LastDrift)
	}

	if h.LastHeartbeat == "" {
		return worsen(snap, HealthWarn, "Agent service has not reached the appliance yet")
	}
	if t, err := time.Parse(time.RFC3339, h.LastHeartbeat); err != nil || now.Sub(t) > StaleServiceHeartbeat {
		return worsen(snap, HealthWarn, "No heartbeat from the agent service since "+h.LastHeartbeat)
	}
	return snap
}

// worsen lowers Overall to h (never raises it) and keeps the first, worst reason.
func worsen(snap Snapshot, h Health, reason string) Snapshot {
	if rank(h) > rank(snap.Overall) {
		snap.Overall = h
		snap.LastError = reason
	} else if snap.LastError == "" {
		snap.LastError = reason
	}
	return snap
}

func rank(h Health) int {
	switch h {
	case HealthOK:
		return 0
	case HealthWarn:
		return 1
	case HealthUnknown:
		return 2
	default:
		return 3
	}
}

// WebFilteringLabel is the tray's "Web filtering:" line. "active" needs both the appliance's
// licence (Refresh) and the service's word that the proxy is applied on this PC.
func (s Snapshot) WebFilteringLabel() string {
	switch {
	case s.ServiceChecked && !s.ServiceReachable:
		return "unknown (agent service not responding)"
	case s.ServiceChecked && !s.ServiceProxyOK:
		return "not applied on this PC"
	case !s.ServerReachable:
		return "unknown (appliance not reached)"
	case !s.WebFiltering:
		return "off"
	case !s.ServiceChecked:
		return "unknown (agent service not asked)"
	default:
		return "active (appliance)"
	}
}
