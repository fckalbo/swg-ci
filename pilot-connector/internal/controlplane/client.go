package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

const maxDLPBatch = 100

// Client implements ports.PolicyClient against the appliance pilot APIs.
type Client struct {
	BaseURL            string
	HTTP               *http.Client
	OnDownloadProgress func(bytes, total int64)

	// anchor: what TLS of HTTP verifies the server against (set by New).
	anchor transport.Anchor
}

func New(baseURL, caCertPath string) (*Client, error) {
	httpClient, anchor, err := transport.NewControlPlaneHTTPClient(caCertPath, 30*time.Second)
	if err != nil {
		return nil, err
	}
	return &Client{BaseURL: transport.TrimBase(baseURL), HTTP: httpClient, anchor: anchor}, nil
}

// PinnedChannel reports whether this client reaches the appliance over the pinned HTTPS control
// channel: an https:// address, verified against the CA the agent pinned (F-002). The unsigned
// sections of desired state are orders only when they arrive over it; plain HTTP never is.
func (c *Client) PinnedChannel() bool {
	return c != nil && c.anchor == transport.AnchorPin && c.https()
}

// CAFileChannel reports whether this client reaches the appliance over https:// verified against
// the recorded CA file of an agent that was never pinned (no skip-verify, no system roots). Such an
// agent takes the unsigned sections over it, and only over it (F-002, CTO ruling round 2).
func (c *Client) CAFileChannel() bool {
	return c != nil && c.anchor == transport.AnchorCAFile && c.https()
}

// VerifiedNextCA is the SHA-256 of the next CA when one of this client's TLS handshakes verified a
// leaf chaining to it (a CA rotation reached :8443), empty otherwise (W2-PF15).
func (c *Client) VerifiedNextCA() string {
	if c == nil || c.HTTP == nil {
		return ""
	}
	return transport.VerifiedNextCA(c.HTTP)
}

func (c *Client) https() bool {
	return strings.HasPrefix(strings.ToLower(c.BaseURL), "https://")
}

const statusProbeTimeout = 5 * time.Second

// ProbeStatus is GET /pilot/status with a 5s deadline. device_id must match.
func (c *Client) ProbeStatus(ctx context.Context, deviceToken, expectDeviceID string) error {
	if c == nil || c.HTTP == nil {
		return fmt.Errorf("no http client")
	}
	ctx, cancel := context.WithTimeout(ctx, statusProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/pilot/status", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if deviceToken != "" {
		req.Header.Set("Authorization", "Bearer "+deviceToken)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var out struct {
		DeviceID string `json:"device_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("status json: %w", err)
	}
	want := strings.TrimSpace(expectDeviceID)
	got := strings.TrimSpace(out.DeviceID)
	if got == "" || (want != "" && got != want) {
		return fmt.Errorf("status device_id mismatch")
	}
	return nil
}

func (c *Client) FetchDesiredState(ctx context.Context, deviceToken string) (domain.DesiredState, error) {
	var out domain.DesiredState
	err := c.doJSON(ctx, http.MethodGet, "/pilot/desired-state", nil, deviceToken, &out)
	return out, err
}

// RefreshResponse is POST /pilot/refresh (30d TTL + generation bump).
type RefreshResponse struct {
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
	TenantID    string `json:"tenant_id"`
}

// RefreshDeviceToken mints a new 30d device JWT. Previous gen is valid for 10 minutes.
func (c *Client) RefreshDeviceToken(ctx context.Context, deviceToken string) (string, error) {
	var out RefreshResponse
	if err := c.doJSON(ctx, http.MethodPost, "/pilot/refresh", nil, deviceToken, &out); err != nil {
		return "", err
	}
	if strings.TrimSpace(out.DeviceToken) == "" {
		return "", fmt.Errorf("empty device_token from /pilot/refresh")
	}
	return out.DeviceToken, nil
}

// PeekProxyMode returns desired network.proxy_mode, or empty if the call fails.
func PeekProxyMode(ctx context.Context, server, token, caPath string) string {
	if strings.TrimSpace(server) == "" || strings.TrimSpace(token) == "" {
		return ""
	}
	c, err := New(server, caPath)
	if err != nil {
		return ""
	}
	ds, err := c.FetchDesiredState(ctx, token)
	if err != nil {
		return ""
	}
	return ds.Network.ProxyMode
}

func (c *Client) AckDesiredState(ctx context.Context, deviceToken string, summary domain.TelemetrySummary) error {
	body, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/pilot/desired-state/ack", body, deviceToken, nil)
}

func (c *Client) Heartbeat(ctx context.Context, deviceToken string, summary domain.TelemetrySummary) error {
	body, err := json.Marshal(map[string]any{
		"ca_ok":                        summary.CAOK,
		"ca_fingerprint":               summary.CAFingerprint,
		"proxy_ok":                     summary.ProxyOK,
		"dns_ok":                       summary.DNSOK,
		"browser_ok":                   summary.BrowserOK,
		"dlp_spool_depth":              summary.DLPSpoolDepth,
		"dlp_spool_quarantined":        summary.DLPSpoolQuarantined,
		"dlp_spool_quarantine_dropped": summary.DLPSpoolQuarantineDropped,
		"installed_browsers":           summary.InstalledBrowsers,
		"hostname":                     summary.Hostname,
		"os_user":                      summary.OSUser,
		"control_plane_url_rejected":   summary.ControlPlaneURLRejected,
	})
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/pilot/heartbeat", body, deviceToken, nil)
}

// PostDLPEvents posts events in chunks of ≤100 and returns total accepted (legacy int API).
func (c *Client) PostDLPEvents(ctx context.Context, deviceToken string, events []domain.DLPEvent) (int, error) {
	resp, err := c.PostDLPEventsFull(ctx, deviceToken, events)
	return resp.Accepted, err
}

// PostDLPEventsFull returns accepted count and decisions[] (must be applied by the agent).
func (c *Client) PostDLPEventsFull(ctx context.Context, deviceToken string, events []domain.DLPEvent) (domain.DLPEventsResponse, error) {
	var all domain.DLPEventsResponse
	for i := 0; i < len(events); i += maxDLPBatch {
		end := i + maxDLPBatch
		if end > len(events) {
			end = len(events)
		}
		chunk := events[i:end]
		body, err := json.Marshal(map[string]any{"events": chunk})
		if err != nil {
			return all, err
		}
		var resp domain.DLPEventsResponse
		if err := c.doJSON(ctx, http.MethodPost, "/pilot/dlp/events", body, deviceToken, &resp); err != nil {
			return all, err
		}
		all.Accepted += resp.Accepted
		all.Decisions = append(all.Decisions, resp.Decisions...)
	}
	return all, nil
}

func (c *Client) RequestSoftware(ctx context.Context, deviceToken, browserID string) error {
	body, err := json.Marshal(map[string]string{"browser_id": browserID})
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/pilot/software/request", body, deviceToken, nil)
}

func (c *Client) PostDLPDecisionOutcomes(ctx context.Context, deviceToken string, outcomes []domain.DLPDecisionOutcome) error {
	if len(outcomes) == 0 {
		return nil
	}
	body, err := json.Marshal(map[string]any{"outcomes": outcomes})
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/pilot/dlp/decision-outcomes", body, deviceToken, nil)
}

func (c *Client) PostDLPJustify(ctx context.Context, deviceToken string, correlationID, justification string) error {
	body, err := json.Marshal(map[string]string{
		"correlation_id": correlationID,
		"justification":  justification,
	})
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/pilot/dlp/justify", body, deviceToken, nil)
}

func (c *Client) doJSON(ctx context.Context, method, path string, body []byte, token string, out any) error {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	if out == nil || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// DownloadPackage streams a hashed installer from the data-plane sidecar.
func (c *Client) DownloadPackage(ctx context.Context, deviceToken, rawURL, dest string) error {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return fmt.Errorf("empty package url")
	}
	if strings.HasPrefix(u, "/") {
		u = c.BaseURL + u
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if deviceToken != "" {
		req.Header.Set("Authorization", "Bearer "+deviceToken)
	}
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	if client.Timeout > 0 && client.Timeout < 2*time.Minute {
		cloned := *client
		cloned.Timeout = 10 * time.Minute
		client = &cloned
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	fh, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer fh.Close()
	total := resp.ContentLength
	src := io.Reader(resp.Body)
	if c.OnDownloadProgress != nil {
		src = &progressReader{r: resp.Body, total: total, fn: c.OnDownloadProgress}
	}
	if _, err := io.Copy(fh, src); err != nil {
		_ = os.Remove(dest)
		return err
	}
	if c.OnDownloadProgress != nil && total > 0 {
		c.OnDownloadProgress(total, total)
	}
	return nil
}

type progressReader struct {
	r     io.Reader
	n     int64
	total int64
	fn    func(bytes, total int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.n += int64(n)
		p.fn(p.n, p.total)
	}
	return n, err
}
