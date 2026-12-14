package diagnostics

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/network"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// QuotaInfo is reserved for future admin-defined site access limits.
type QuotaInfo struct {
	Enabled      bool     `json:"enabled"`
	Message      string   `json:"message"`
	LimitedSites []string `json:"limited_sites"`
}

// Check is one diagnostic probe result.
type Check struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, error
	Detail string `json:"detail"`
}

// Report is the full troubleshooting scan payload.
type Report struct {
	ScannedAt     time.Time `json:"scanned_at"`
	AgentVersion  string    `json:"agent_version"`
	Hostname      string    `json:"hostname"`
	Domain        string    `json:"domain"`
	DomainJoined  bool      `json:"domain_joined"`
	IPAddresses   []string  `json:"ip_addresses"`
	OS            string    `json:"os"`
	ServerURL     string    `json:"server_url"`
	DeviceID      string    `json:"device_id"`
	ProxyServer   string    `json:"proxy_server"`
	Quota         QuotaInfo `json:"quota"`
	Checks        []Check   `json:"checks"`
	Errors        []string  `json:"errors"`
	Summary       string    `json:"summary"`
	OverallStatus string    `json:"overall_status"`
}

// Scan runs all connectivity and agent health checks.
func Scan() Report {
	host := collectHostInfo()
	snap := agent.Refresh()
	st, _ := state.Load()

	serverHost, serverPort := parseServer(st.Server)
	rs, _ := state.LoadRuntimeStatus()
	proxyHost, proxyPort := resolveProxy(rs.GatewayHost, rs.HTTPPort, network.ReadObservedProxyServer())

	checks := []Check{
		checkAgentProcess(),
		checkEnrollment(snap),
		checkSidecar(st.Server, serverHost, serverPort, snap),
		checkProxy(proxyHost, proxyPort, snap),
		checkHeartbeat(snap),
		checkLicense(snap),
		checkCA(snap),
		checkADDomain(host.DomainJoined, host.Domain),
		checkWebFiltering(snap),
	}

	var errs []string
	for _, c := range checks {
		if c.Status == "error" {
			errs = append(errs, c.Name+": "+c.Detail)
		}
	}
	summary := "[ No Errors ]"
	overall := "ok"
	if len(errs) > 0 {
		summary = fmt.Sprintf("[ %d Error(s) ]", len(errs))
		overall = "error"
	} else {
		for _, c := range checks {
			if c.Status == "warn" {
				overall = "warn"
				summary = "[ Warnings ]"
			}
		}
	}

	proxy := ""
	if proxyHost != "" {
		proxy = net.JoinHostPort(proxyHost, proxyPort)
	}

	return Report{
		ScannedAt:     time.Now().UTC(),
		AgentVersion:  Version,
		Hostname:      host.Hostname,
		Domain:        host.Domain,
		DomainJoined:  host.DomainJoined,
		IPAddresses:   host.IPAddresses,
		OS:            host.OS,
		ServerURL:     st.Server,
		DeviceID:      st.DeviceID,
		ProxyServer:   proxy,
		Quota:         QuotaInfo{Enabled: false, Message: "Not configured (admin policy coming soon)", LimitedSites: nil},
		Checks:        checks,
		Errors:        errs,
		Summary:       summary,
		OverallStatus: overall,
	}
}

func checkAgentProcess() Check {
	ok, detail := agentProcessRunning()
	status := "ok"
	if !ok {
		status = "error"
	}
	return Check{ID: "agent_process", Name: "Agent service", Status: status, Detail: detail}
}

func checkEnrollment(snap agent.Snapshot) Check {
	if snap.Enrolled {
		return Check{ID: "enrollment", Name: "Device enrollment", Status: "ok", Detail: "Enrolled — " + snap.DeviceID}
	}
	return Check{ID: "enrollment", Name: "Device enrollment", Status: "error", Detail: "Not enrolled — run SWG-Agent-CLI enroll"}
}

func checkSidecar(serverURL, host, port string, snap agent.Snapshot) Check {
	if strings.TrimSpace(host) == "" {
		return Check{ID: "sidecar", Name: "Appliance API (sidecar)", Status: "warn", Detail: "not enrolled"}
	}
	if port == "" {
		return Check{ID: "sidecar", Name: "Appliance API (sidecar)", Status: "warn", Detail: "not enrolled"}
	}
	addr := net.JoinHostPort(host, port)
	ok, detail := tcpReachable(addr)
	if !ok {
		return Check{ID: "sidecar", Name: "Appliance API (sidecar)", Status: "error", Detail: detail}
	}
	healthURL := sidecarHealthURL(serverURL, addr)
	if err := httpOK(healthURL); err != nil {
		return Check{ID: "sidecar", Name: "Appliance API (sidecar)", Status: "error", Detail: err.Error()}
	}
	if snap.ServerReachable {
		return Check{ID: "sidecar", Name: "Appliance API (sidecar)", Status: "ok", Detail: "Port " + port + " reachable, /pilot/status OK"}
	}
	return Check{ID: "sidecar", Name: "Appliance API (sidecar)", Status: "warn", Detail: "Port " + port + " reachable but status API failed"}
}

func checkProxy(host, port string, snap agent.Snapshot) Check {
	if strings.TrimSpace(host) == "" {
		return Check{ID: "proxy", Name: "Web proxy (Envoy)", Status: "warn", Detail: "no proxy from desired-state or WinINET"}
	}
	addr := host
	if port != "" {
		addr = net.JoinHostPort(host, port)
	}
	ok, detail := tcpReachable(addr)
	if !ok {
		return Check{ID: "proxy", Name: "Web proxy (Envoy)", Status: "error", Detail: detail}
	}
	proxyURL := "http://" + addr
	if err := proxyFetch(proxyURL, "http://example.com/"); err != nil {
		return Check{ID: "proxy", Name: "Web proxy (Envoy)", Status: "error", Detail: err.Error()}
	}
	if snap.WebFiltering {
		return Check{ID: "proxy", Name: "Web proxy (Envoy)", Status: "ok", Detail: "Port " + port + " — filtering active"}
	}
	return Check{ID: "proxy", Name: "Web proxy (Envoy)", Status: "ok", Detail: "Port " + port + " reachable"}
}

func checkHeartbeat(snap agent.Snapshot) Check {
	if snap.LastHeartbeat == "" {
		return Check{ID: "heartbeat", Name: "Last heartbeat", Status: "warn", Detail: "Never sent"}
	}
	age := agent.FormatLastHeartbeat(snap.LastHeartbeat)
	if snap.Overall == agent.HealthError && strings.Contains(snap.LastError, "revoked") {
		return Check{ID: "heartbeat", Name: "Last heartbeat", Status: "error", Detail: age + " — " + snap.LastError}
	}
	return Check{ID: "heartbeat", Name: "Last heartbeat", Status: "ok", Detail: age}
}

func checkLicense(snap agent.Snapshot) Check {
	if !snap.Enrolled {
		return Check{ID: "license", Name: "Appliance license", Status: "warn", Detail: "Not enrolled"}
	}
	if snap.LicenseValid {
		return Check{ID: "license", Name: "Appliance license", Status: "ok", Detail: snap.LicenseStatus + " (valid)"}
	}
	return Check{ID: "license", Name: "Appliance license", Status: "error", Detail: snap.LicenseStatus + " (invalid)"}
}

func checkCA(snap agent.Snapshot) Check {
	if snap.CAInstalled {
		return Check{ID: "ca", Name: "Gateway CA trust", Status: "ok", Detail: snap.CADetail}
	}
	return Check{ID: "ca", Name: "Gateway CA trust", Status: "warn", Detail: snap.CADetail}
}

func checkADDomain(joined bool, domain string) Check {
	if joined && domain != "" && !strings.EqualFold(domain, "WORKGROUP") {
		return Check{ID: "ad", Name: "Active Directory", Status: "ok", Detail: "Joined to " + domain}
	}
	if joined {
		return Check{ID: "ad", Name: "Active Directory", Status: "warn", Detail: "Workgroup — not domain joined"}
	}
	return Check{ID: "ad", Name: "Active Directory", Status: "warn", Detail: "Not domain joined"}
}

func checkWebFiltering(snap agent.Snapshot) Check {
	if snap.WebFiltering {
		return Check{ID: "web_filter", Name: "Web filtering policy", Status: "ok", Detail: "Active on appliance"}
	}
	return Check{ID: "web_filter", Name: "Web filtering policy", Status: "warn", Detail: "Off or unreachable"}
}

func tcpReachable(addr string) (bool, string) {
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false, "Cannot connect to " + addr + ": " + err.Error()
	}
	_ = conn.Close()
	return true, "Connected to " + addr
}

func httpOK(u string) error {
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, u)
	}
	return nil
}

func proxyFetch(proxyURL, target string) error {
	proxy, err := url.Parse(proxyURL)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxy),
		},
	}
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("proxy returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func sidecarHealthURL(serverURL, addr string) string {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		return strings.TrimRight(u.Scheme+"://"+u.Host, "/") + "/health"
	}
	return "http://" + addr + "/health"
}

func parseServer(server string) (host, port string) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", ""
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return "", ""
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Hostname()
		if host == "" {
			return "", ""
		}
		switch u.Scheme {
		case "https":
			return host, "443"
		case "http":
			return host, "80"
		default:
			return host, ""
		}
	}
	return h, p
}

func resolveProxy(desiredHost string, desiredPort int, observed string) (host, port string) {
	host = strings.TrimSpace(desiredHost)
	if host != "" && desiredPort > 0 {
		return host, strconv.Itoa(desiredPort)
	}
	observed = strings.TrimSpace(observed)
	if observed == "" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(observed); err == nil {
		return h, p
	}
	return observed, ""
}
