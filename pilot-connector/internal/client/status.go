package client

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// PilotStatus is returned by GET /pilot/status (device JWT).
type PilotStatus struct {
	DeviceID          string   `json:"device_id"`
	DeviceStatus      string   `json:"device_status"`
	LicenseStatus     string   `json:"license_status"`
	LicenseValid      bool     `json:"license_valid"`
	SeatLicenseValid  bool     `json:"seat_license_valid"`
	LicenseMessage    string   `json:"license_message"`
	EnabledFeatures   []string `json:"enabled_features"`
	WebFiltering      bool     `json:"web_filtering"`
	EmailFiltering    bool     `json:"email_filtering"`
	DataPlaneEnforced bool     `json:"data_plane_enforced"`
}

func (a *API) FetchStatus(deviceToken string) (PilotStatus, error) {
	req, err := http.NewRequest(http.MethodGet, a.BaseURL+"/pilot/status", nil)
	if err != nil {
		return PilotStatus{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+deviceToken)
	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		return PilotStatus{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return PilotStatus{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PilotStatus{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out PilotStatus
	if err := json.Unmarshal(raw, &out); err != nil {
		return PilotStatus{}, err
	}
	return out, nil
}
