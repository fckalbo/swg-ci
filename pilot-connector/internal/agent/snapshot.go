package agent

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/client"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Snapshot is the tray/CLI view of endpoint health.
type Snapshot struct {
	Enrolled         bool
	Server           string
	DeviceID         string
	LastHeartbeat    string
	ServerReachable  bool
	LicenseStatus    string
	LicenseValid     bool
	SeatLicenseValid bool
	WebFiltering     bool
	EmailFiltering   bool
	CAInstalled      bool
	CADetail         string
	LastError        string
	Overall          Health
	// What the agent service reported over the pipe (ApplyServiceHealth). ServiceChecked is
	// false until the tray asked; the licence probe above never sets these.
	ServiceChecked   bool
	ServiceReachable bool
	ServiceProxyOK   bool
	ServiceDrift     string
}

type Health int

const (
	HealthUnknown Health = iota
	HealthOK
	HealthWarn
	HealthError
)

func (h Health) Label() string {
	switch h {
	case HealthOK:
		return "Connected"
	case HealthWarn:
		return "Warning"
	case HealthError:
		return "Problem"
	default:
		return "Unknown"
	}
}

// Refresh loads local state, probes server /pilot/status, and checks CA trust.
func Refresh() Snapshot {
	st, err := state.Load()
	if err != nil {
		return Snapshot{LastError: err.Error(), Overall: HealthError}
	}
	token := identity.CurrentDeviceToken()
	snap := Snapshot{
		Enrolled:      st.DeviceID != "" && token != "",
		Server:        st.Server,
		DeviceID:      st.DeviceID,
		LastHeartbeat: st.LastHeartbeat,
	}
	if rs, err := state.LoadRuntimeStatus(); err == nil && rs.LastHeartbeat != "" {
		snap.LastHeartbeat = rs.LastHeartbeat
	}
	if !snap.Enrolled {
		snap.LastError = "Not enrolled"
		snap.Overall = HealthError
		return snap
	}

	caPath := st.CACertPath
	if caPath == "" {
		caPath = defaultCAPath()
	}
	installed, detail := ca.VerifyTrusted(caPath)
	snap.CAInstalled = installed
	snap.CADetail = detail

	api, err := client.New(st.Server, resolveCA(st))
	if err != nil {
		snap.LastError = err.Error()
		snap.Overall = HealthError
		return snap
	}

	status, err := api.FetchStatus(token)
	if err != nil {
		snap.LastError = err.Error()
		snap.ServerReachable = false
		snap.Overall = HealthError
		if strings.Contains(strings.ToLower(err.Error()), "403") {
			snap.LicenseStatus = "INVALID"
			snap.Overall = HealthWarn
		}
		return snap
	}

	snap.ServerReachable = true
	snap.LicenseStatus = status.LicenseStatus
	snap.LicenseValid = status.LicenseValid
	snap.SeatLicenseValid = status.SeatLicenseValid
	snap.WebFiltering = status.WebFiltering
	snap.EmailFiltering = status.EmailFiltering

	if status.DeviceStatus == "revoked" {
		snap.LastError = "Device revoked — re-enroll required"
		snap.Overall = HealthError
		return snap
	}
	if !status.LicenseValid {
		snap.LastError = status.LicenseMessage
		if snap.LastError == "" {
			snap.LastError = "Appliance license invalid"
		}
		snap.Overall = HealthWarn
	} else if !snap.CAInstalled {
		snap.LastError = "Gateway CA not in trust store"
		snap.Overall = HealthWarn
	} else {
		snap.Overall = HealthOK
	}
	return snap
}

// SendHeartbeat posts /pilot/heartbeat and updates local last_heartbeat on success.
func SendHeartbeat() error {
	st, err := state.Load()
	if err != nil {
		return err
	}
	token := identity.CurrentDeviceToken()
	if token == "" {
		return fmt.Errorf("not enrolled")
	}
	api, err := client.New(st.Server, resolveCA(st))
	if err != nil {
		return err
	}
	trustBody := map[string]any{}
	caPath := resolveCA(st)
	if caPath != "" {
		ok, _ := ca.VerifyTrusted(caPath)
		trustBody["ca_ok"] = ok
		if raw, rerr := os.ReadFile(caPath); rerr == nil {
			if fp, ferr := trust.FingerprintSHA256(raw); ferr == nil {
				trustBody["ca_fingerprint"] = fp
			}
		}
	}
	code, body, err := api.HeartbeatWithTrust(token, trustBody)
	if err != nil {
		return err
	}
	switch code {
	case 200:
		return state.TouchHeartbeat()
	case 404, 401:
		_ = state.ClearEnrollment()
		return fmt.Errorf("re-enroll required: %s", strings.TrimSpace(string(body)))
	case 403:
		return fmt.Errorf("license invalid: %s", strings.TrimSpace(string(body)))
	default:
		return fmt.Errorf("heartbeat HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
}

func resolveCA(st state.File) string {
	if v := os.Getenv("PILOT_CA_CERT"); v != "" {
		return v
	}
	return st.CACertPath
}

func defaultCAPath() string {
	if v := os.Getenv("PILOT_CA_CERT"); v != "" {
		return v
	}
	st, _ := state.Load()
	return st.CACertPath
}

// FormatLastHeartbeat returns a human-readable age string.
func FormatLastHeartbeat(iso string) string {
	if iso == "" {
		return "never"
	}
	t, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		return iso
	}
	d := time.Since(t).Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh ago", int(d.Hours()))
}
