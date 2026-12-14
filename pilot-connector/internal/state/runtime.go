package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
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

// StatusHeartbeat picks a last_heartbeat for CLI/status.
// Pipe (live service) wins, then runtime-status.json. Never use DPAPI state.json.
func StatusHeartbeat(pipeHB string, pipeOK bool, runtime RuntimeStatus) (value, source string) {
	if pipeOK {
		if strings.TrimSpace(pipeHB) != "" {
			return pipeHB, "pipe"
		}
		return time.Now().UTC().Format(time.RFC3339), "pipe"
	}
	if strings.TrimSpace(runtime.LastHeartbeat) != "" {
		return runtime.LastHeartbeat, "runtime-status"
	}
	return "", "none"
}
