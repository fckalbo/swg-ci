package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// RuntimeStatus is a non-secret on-disk snapshot of the last successful
// sidecar heartbeat. CLI/status reads this instead of rewriting DPAPI state.json.
type RuntimeStatus struct {
	LastHeartbeat string `json:"last_heartbeat,omitempty"`
	BrowserOK     bool   `json:"browser_ok"`
	ProxyOK       bool   `json:"proxy_ok"`
	CAOK          bool   `json:"ca_ok"`
	DNSOK         bool   `json:"dns_ok"`
	LastDrift     string `json:"last_drift,omitempty"`
	Overall       string `json:"overall,omitempty"`
	ProxyMode     string `json:"proxy_mode,omitempty"`
	GatewayHost   string `json:"gateway_host,omitempty"`
	HTTPPort      int    `json:"http_port,omitempty"`
}

func RuntimePath() string {
	return filepath.Join(Dir(), "runtime-status.json")
}

func LoadRuntimeStatus() (RuntimeStatus, error) {
	raw, err := os.ReadFile(RuntimePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RuntimeStatus{}, nil
		}
		return RuntimeStatus{}, err
	}
	var s RuntimeStatus
	if err := json.Unmarshal(raw, &s); err != nil {
		return RuntimeStatus{}, err
	}
	return s, nil
}

func WriteRuntimeStatus(s RuntimeStatus) error {
	if err := os.MkdirAll(Dir(), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(RuntimePath(), raw, 0o644)
}

// NotEnrolledHeartbeat is the last_heartbeat CLI/status shows on a PC with no enrolment.
const NotEnrolledHeartbeat = "not enrolled - no heartbeat yet"

// NoHeartbeatYet is the last_heartbeat CLI/status shows when the service answers on its pipe but has
// sent no heartbeat since it started.
const NoHeartbeatYet = "no heartbeat yet"

// StatusHeartbeat picks a last_heartbeat for CLI/status.
// Pipe (live service) wins, then runtime-status.json. Never the heartbeat in DPAPI state.json.
// W6F-INSTALL-R4: when no heartbeat is recorded, a PC with no enrolment (no device_id in
// state.json) says so: the service answers on its pipe before the enrolment, so a live pipe is
// not a heartbeat. A state.json that cannot be read is never taken for "not enrolled".
func StatusHeartbeat(pipeHB string, pipeOK bool, runtime RuntimeStatus) (value, source string) {
	if pipeOK && strings.TrimSpace(pipeHB) != "" {
		return pipeHB, "pipe"
	}
	if !pipeOK && strings.TrimSpace(runtime.LastHeartbeat) != "" {
		return runtime.LastHeartbeat, "runtime-status"
	}
	if f, err := Load(); err == nil && f.DeviceID == "" {
		return NotEnrolledHeartbeat, "none"
	}
	if pipeOK {
		// W6F-INSTALL-R5: the service answers but has sent no heartbeat yet; never a made-up now().
		return NoHeartbeatYet, "pipe"
	}
	return "", "none"
}
