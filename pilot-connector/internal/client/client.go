package client

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/osuser"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

// API wraps HTTPS calls to the management gateway with optional pilot CA pinning.
type API struct {
	BaseURL    string
	HTTPClient *http.Client
}

func New(baseURL string, caCertPath string) (*API, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("server URL is required")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	if transport.InsecureSkipVerifyRequested() {
		tr.TLSClientConfig.InsecureSkipVerify = true
	} else if caCertPath != "" {
		pool, err := loadCAPool(caCertPath)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig.RootCAs = pool
	}

	return &API{
		BaseURL: baseURL,
		HTTPClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: tr,
		},
	}, nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA cert %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("invalid CA cert PEM: %s", path)
	}
	return pool, nil
}

type enrollRequest struct {
	Code     string `json:"code"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
}

type enrollResponse struct {
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
	// AppliancePin: the appliance's CA and box key fingerprints; the agent compares them with
	// its install bundle and aborts on a mismatch (F-002).
	AppliancePin AppliancePin `json:"appliance_pin"`
}

// AppliancePin is the enrol answer's fingerprint pair (SHA-256 hex of the DER).
type AppliancePin struct {
	CASHA256     string `json:"ca_sha256"`
	BoxKeySHA256 string `json:"box_key_sha256"`
}

func (a *API) Enroll(code, hostname, osName string) (enrollResponse, error) {
	body, err := json.Marshal(enrollRequest{Code: code, Hostname: hostname, OS: osName})
	if err != nil {
		return enrollResponse{}, err
	}
	return doJSON[enrollResponse](a, http.MethodPost, "/pilot/enroll", body, "")
}

func (a *API) Heartbeat(deviceToken string) (int, []byte, error) {
	return a.HeartbeatWithTrust(deviceToken, nil)
}

// HeartbeatWithTrust posts heartbeat including optional CA trust telemetry.
func (a *API) HeartbeatWithTrust(deviceToken string, trust map[string]any) (int, []byte, error) {
	payload := map[string]any{}
	if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
		payload["hostname"] = strings.TrimSpace(hn)
	}
	if u := osuser.Interactive(); u != "" {
		payload["os_user"] = u
	}
	for k, v := range trust {
		payload[k] = v
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, a.BaseURL+"/pilot/heartbeat", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+deviceToken)
	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

type dlpEventsResponse struct {
	Accepted  int   `json:"accepted"`
	Decisions []any `json:"decisions"`
}

// PostDlpEvents uploads endpoint DLP visibility events (offline spool flush).
func (a *API) PostDlpEvents(deviceToken string, events any) (int, error) {
	body, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		return 0, err
	}
	out, err := doJSON[dlpEventsResponse](a, http.MethodPost, "/pilot/dlp/events", body, deviceToken)
	if err != nil {
		return 0, err
	}
	return out.Accepted, nil
}

// FetchDlpPolicy pulls the shared endpoint DLP policy snapshot.
func (a *API) FetchDlpPolicy(deviceToken string) (map[string]any, error) {
	return doJSON[map[string]any](a, http.MethodGet, "/pilot/dlp/policy", nil, deviceToken)
}

type gatewayProfile struct {
	GatewayHost             string   `json:"gateway_host"`
	HTTPPort                int      `json:"http_port"`
	HTTPSPort               int      `json:"https_port"`
	BypassList              []string `json:"bypass_list"`
	UpstreamParentProxyHost string   `json:"upstream_parent_proxy_host"`
	UpstreamParentProxyPort *int     `json:"upstream_parent_proxy_port"`
}

func (a *API) FetchClientGateway(adminToken string) (gatewayProfile, error) {
	req, err := http.NewRequest(http.MethodGet, a.BaseURL+"/admin/network/client-gateway", nil)
	if err != nil {
		return gatewayProfile{}, err
	}
	req.Header.Set("Accept", "application/json")
	if adminToken != "" {
		req.Header.Set("Authorization", "Bearer "+adminToken)
	}
	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		return gatewayProfile{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return gatewayProfile{}, fmt.Errorf("client-gateway HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var profile gatewayProfile
	if err := json.Unmarshal(raw, &profile); err != nil {
		return gatewayProfile{}, err
	}
	return profile, nil
}

func doJSON[T any](a *API, method, path string, body []byte, bearer string) (T, error) {
	var zero T
	req, err := http.NewRequest(method, a.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return zero, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		return zero, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return zero, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, err
	}
	return out, nil
}
