package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// licenceOK is what Refresh returns when the /pilot/status licence probe and the CA check pass.
func licenceOK() Snapshot {
	return Snapshot{
		Enrolled: true, Server: "https://appliance.example:8443", DeviceID: "d1",
		ServerReachable: true, LicenseStatus: "VALID", LicenseValid: true,
		WebFiltering: true, CAInstalled: true, Overall: HealthOK,
	}
}

func goodService(now time.Time) ipc.HealthBody {
	return ipc.HealthBody{
		DeviceID: "d1", Server: "https://appliance.example:8443", ProxyOK: true, CAOK: true,
		LastHeartbeat: now.Add(-30 * time.Second).UTC().Format(time.RFC3339),
	}
}

// AG-08: the tray said "Connected / Web filtering: active" from the licence probe alone.
func TestTrayServiceStoppedIsAProblem(t *testing.T) {
	now := time.Now()
	snap := ApplyServiceHealth(licenceOK(), ipc.HealthBody{}, errors.New("pipe not found"), now)
	if snap.Overall != HealthError {
		t.Fatalf("service down must be a problem, got %v", snap.Overall.Label())
	}
	if !strings.Contains(snap.LastError, "service") {
		t.Fatalf("last error should name the service: %q", snap.LastError)
	}
	if snap.WebFilteringLabel() == "active (appliance)" {
		t.Fatalf("web filtering cannot be active when the service is not answering")
	}
}

func TestTrayProxyNotAppliedIsAProblem(t *testing.T) {
	now := time.Now()
	h := goodService(now)
	h.ProxyOK = false
	h.LastDrift = "proxy_apply_failed"
	snap := ApplyServiceHealth(licenceOK(), h, nil, now)
	if snap.Overall != HealthError {
		t.Fatalf("proxy not applied must be a problem, got %v", snap.Overall.Label())
	}
	if snap.WebFilteringLabel() == "active (appliance)" {
		t.Fatalf("web filtering shown active while the proxy is not applied")
	}
	if !strings.Contains(snap.LastError, "proxy_apply_failed") {
		t.Fatalf("last error should carry the drift: %q", snap.LastError)
	}
}

func TestTrayDriftIsAWarning(t *testing.T) {
	now := time.Now()
	h := goodService(now)
	h.LastDrift = "ca_missing"
	snap := ApplyServiceHealth(licenceOK(), h, nil, now)
	if snap.Overall != HealthWarn || !strings.Contains(snap.LastError, "ca_missing") {
		t.Fatalf("drift must warn: %v %q", snap.Overall.Label(), snap.LastError)
	}
}

func TestTrayServiceNotEnrolled(t *testing.T) {
	now := time.Now()
	h := goodService(now)
	h.DeviceID = ""
	snap := ApplyServiceHealth(licenceOK(), h, nil, now)
	if snap.Overall != HealthError {
		t.Fatalf("service not enrolled must be a problem, got %v", snap.Overall.Label())
	}
}

func TestTrayStaleHeartbeatIsAWarning(t *testing.T) {
	now := time.Now()
	h := goodService(now)
	h.LastHeartbeat = now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	snap := ApplyServiceHealth(licenceOK(), h, nil, now)
	if snap.Overall != HealthWarn {
		t.Fatalf("old heartbeat must warn, got %v", snap.Overall.Label())
	}
	h.LastHeartbeat = ""
	if snap := ApplyServiceHealth(licenceOK(), h, nil, now); snap.Overall != HealthWarn {
		t.Fatalf("no heartbeat yet must warn, got %v", snap.Overall.Label())
	}
}

func TestTrayAllGoodIsConnected(t *testing.T) {
	now := time.Now()
	snap := ApplyServiceHealth(licenceOK(), goodService(now), nil, now)
	if snap.Overall != HealthOK || snap.LastError != "" {
		t.Fatalf("want Connected, got %v %q", snap.Overall.Label(), snap.LastError)
	}
	if snap.WebFilteringLabel() != "active (appliance)" {
		t.Fatalf("label %q", snap.WebFilteringLabel())
	}
}

// The service being fine never hides a licence or CA problem found by the probe.
func TestTrayKeepsTheWorseLicenceState(t *testing.T) {
	now := time.Now()
	lic := licenceOK()
	lic.LicenseValid = false
	lic.LastError = "Appliance license invalid"
	lic.Overall = HealthWarn
	snap := ApplyServiceHealth(lic, goodService(now), nil, now)
	if snap.Overall != HealthWarn || snap.LastError != "Appliance license invalid" {
		t.Fatalf("got %v %q", snap.Overall.Label(), snap.LastError)
	}
}
