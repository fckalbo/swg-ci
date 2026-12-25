package selftest

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// Runner holds what host checks need; commands are injectable for tests.
type Runner struct {
	Project         string // compose project, e.g. swg-project
	MgmtIP          string // SWG_MGMT_IP
	DataIP          string // SWG_DATA_IP
	AdminUIScheme   string // ADMIN_UI_SCHEME
	AdminUICACert   string // path to the Pilot CA used by the HTTPS Admin UI
	AdminUICert     string // path to the Admin UI leaf (certs/admin-ui/admin-ui.crt)
	DiskPaths       []string
	DiskEncryptRoot string // optional root for ST-19 state file (tests)
	Exec            func(name string, args ...string) (string, error)
	HTTP            *http.Client
	Statfs          func(path string) (usedPct float64, err error)
}

// NewRunner returns a Runner with real command / HTTP / statfs implementations.
func NewRunner(project, mgmtIP, dataIP string) *Runner {
	statfs := func(path string) (float64, error) {
		var st syscall.Statfs_t
		if err := syscall.Statfs(path, &st); err != nil {
			return 0, err
		}
		total := float64(st.Blocks) * float64(st.Bsize)
		free := float64(st.Bavail) * float64(st.Bsize)
		if total == 0 {
			return 0, fmt.Errorf("empty filesystem")
		}
		return 100 * (total - free) / total, nil
	}
	// A test disk reading only under the disposable-VM marker (W9-SEC1 R4).
	if v := strings.TrimSpace(diskencrypt.TestEnvValue("AMASTAN_SELFTEST_DISK_USED_PCT")); v != "" {
		pct, err := strconv.ParseFloat(v, 64)
		if err == nil {
			statfs = func(string) (float64, error) { return pct, nil }
		}
	}
	return &Runner{
		Project:       project,
		MgmtIP:        mgmtIP,
		DataIP:        dataIP,
		AdminUIScheme: "http",
		DiskPaths:     []string{"/", "/var/lib/docker"},
		Exec: func(name string, args ...string) (string, error) {
			out, err := exec.Command(name, args...).CombinedOutput()
			return string(out), err
		},
		HTTP: &http.Client{
			Timeout:       6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		Statfs: statfs,
	}
}

// ---------- ST-01 services ----------

// oneShot containers are expected to exit 0 after doing their job.
func oneShot(name string) bool {
	n := strings.TrimSuffix(name, "-1")
	// Goblin one-shots: goblin-volume-init matches -init; goblin-turn-render renders
	// turnserver.conf and exits 0 (rc10 reported it as a stopped service).
	return strings.HasSuffix(n, "-init") || strings.Contains(name, "-init-") || strings.HasSuffix(n, "-render")
}

// ParseDockerPs turns `docker ps -a --format '{{.Names}}\t{{.Status}}'` into a check.
func ParseDockerPs(out string) Check {
	c := Check{ID: "ST-01", Title: "All services healthy"}
	var bad []string
	running := 0
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		name, status, _ := strings.Cut(line, "\t")
		switch {
		case strings.HasPrefix(status, "Restarting"):
			bad = append(bad, name+" restarting")
		case strings.Contains(status, "(unhealthy)"):
			bad = append(bad, name+" unhealthy")
		case strings.HasPrefix(status, "Exited"):
			if !(oneShot(name) && strings.HasPrefix(status, "Exited (0)")) {
				bad = append(bad, name+" stopped ("+status+")")
			}
		case strings.HasPrefix(status, "Up"):
			running++
		}
	}
	if len(bad) > 0 {
		c.Status, c.Detail = Fail, strings.Join(bad, "; ")
		c.Fix = "amastan status · docker compose restart <service>"
		return c
	}
	if running == 0 {
		c.Status, c.Detail = Fail, "no service is running"
		c.Fix = "amastan status · docker compose restart"
		return c
	}
	c.Status, c.Detail = Pass, fmt.Sprintf("%d services up, none restarting or unhealthy", running)
	return c
}

func (r *Runner) Services() Check {
	out, err := r.Exec("docker", "ps", "-a", "--filter", "label=com.docker.compose.project="+r.Project,
		"--format", "{{.Names}}\t{{.Status}}")
	if err != nil {
		return Check{ID: "ST-01", Title: "All services healthy", Status: Fail, Detail: "docker not reachable: " + firstLine(out, err)}
	}
	return ParseDockerPs(out)
}

// ---------- ST-02 planes ----------

// lanPorts must never listen on every interface (0.0.0.0 / [::] / *): planes rule.
var lanPorts = map[int]string{
	80: "proxy", 443: "proxy", 8010: "agent enrol", 8443: "agent control plane", 8080: "Admin UI",
	8090: "Keycloak", 9090: "Prometheus", 9093: "Alertmanager", 4443: "remote browser", 3000: "Grafana",
	8000: "sidecar", 6379: "Redis", 27017: "Mongo", 19530: "Milvus", 9901: "Envoy admin",
}

// mgmtListenPorts may bind only on SWG_MGMT_IP (management plane).
var mgmtListenPorts = map[int]string{
	22: "SSH", 8080: "Admin UI", 8090: "Keycloak", 9090: "Prometheus", 9093: "Alertmanager",
}

// dataListenPorts may bind only on SWG_DATA_IP (data / client plane).
// 3478 is the Goblin TURN server (GOBLIN_TURN_PORT), published on the data address.
var dataListenPorts = map[int]string{
	80: "proxy", 443: "proxy", 8010: "agent enrol", 8443: "agent control plane", 4443: "remote browser",
	3478: "remote browser TURN",
}

func parseListenHostPort(local string) (host string, port int, ok bool) {
	if strings.HasPrefix(local, "[") {
		end := strings.Index(local, "]:")
		if end < 0 {
			return "", 0, false
		}
		host = local[1:end]
		port, err := strconv.Atoi(local[end+2:])
		if err != nil {
			return "", 0, false
		}
		return host, port, true
	}
	i := strings.LastIndex(local, ":")
	if i < 0 {
		return "", 0, false
	}
	host = local[:i]
	port, err := strconv.Atoi(local[i+1:])
	if err != nil {
		return "", 0, false
	}
	return host, port, true
}

// isLoopbackHost recognises the full loopback range (127.0.0.0/8, ::1), including scoped addresses
// from `ss` (e.g. 127.0.0.53%lo). Link-local addresses (fe80::/10) are not loopback: ParseSS treats
// them like any other non-mgmt/data bind and may WARN with "listener on other address …".
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if zone, _, ok := strings.Cut(host, "%"); ok {
		host = zone
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isWildcardHost(host string) bool {
	return host == "0.0.0.0" || host == "[::]" || host == "*" || host == "::"
}

func planeExpected(port int, mgmtIP, dataIP, adminUIScheme string) (mgmt, data bool) {
	if _, ok := mgmtListenPorts[port]; ok {
		mgmt = true
	}
	if _, ok := dataListenPorts[port]; ok {
		data = true
	}
	if strings.EqualFold(adminUIScheme, "https") && port == 8443 {
		mgmt = true
	}
	if mgmtIP != "" && mgmtIP == dataIP {
		return mgmt || data, mgmt || data
	}
	return mgmt, data
}

func listenerRole(port int, adminUIScheme string) string {
	if port == 8443 && strings.EqualFold(adminUIScheme, "https") {
		return "Admin UI HTTPS"
	}
	if role, ok := lanPorts[port]; ok {
		return role
	}
	return fmt.Sprintf(":%d", port)
}

// ParseSS reads `ss -ltnH`: fails on known LAN roles bound to every interface; warns on other plane issues.
func ParseSS(out, mgmtIP, dataIP, adminUIScheme string) Check {
	const ipsUnknown = "management/data IPs unknown — plane check not run"
	if adminUIScheme == "" {
		adminUIScheme = "http"
	}
	c := Check{ID: "ST-02", Title: "Services bound to the right network only"}
	var wideFail, wideWarn, otherAddr, unexpected []string
	sshWide := false
	planesKnown := mgmtIP != "" || dataIP != ""
	bothIPsUnknown := mgmtIP == "" && dataIP == ""

	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		host, port, ok := parseListenHostPort(f[3])
		if !ok {
			continue
		}
		if isLoopbackHost(host) {
			continue
		}
		if isWildcardHost(host) {
			if port == 22 {
				sshWide = true
				continue
			}
			if role, known := lanPorts[port]; known {
				wideFail = append(wideFail, fmt.Sprintf("%s :%d on every network", role, port))
			} else {
				wideWarn = append(wideWarn, fmt.Sprintf("unexpected listener on every network :%d", port))
			}
			continue
		}
		onMgmt := mgmtIP != "" && host == mgmtIP
		onData := dataIP != "" && host == dataIP
		if !onMgmt && !onData {
			otherAddr = append(otherAddr, fmt.Sprintf("listener on other address %s:%d", host, port))
			continue
		}
		if !planesKnown {
			continue
		}
		expectMgmt, expectData := planeExpected(port, mgmtIP, dataIP, adminUIScheme)
		role := listenerRole(port, adminUIScheme)
		switch {
		case onMgmt && onData:
			if !expectMgmt && !expectData {
				unexpected = append(unexpected, fmt.Sprintf("management/data: unexpected listener %s", role))
			}
		case onMgmt:
			if expectData && !expectMgmt {
				unexpected = append(unexpected, fmt.Sprintf("management: data-plane service %s", role))
			} else if !expectMgmt {
				unexpected = append(unexpected, fmt.Sprintf("management: unexpected listener %s", role))
			}
		case onData:
			if expectMgmt && !expectData {
				unexpected = append(unexpected, fmt.Sprintf("data: management-plane service %s", role))
			} else if !expectData {
				unexpected = append(unexpected, fmt.Sprintf("data: unexpected listener %s", role))
			}
		}
	}
	var warns []string
	warns = append(warns, wideWarn...)
	warns = append(warns, otherAddr...)
	warns = append(warns, unexpected...)
	if sshWide {
		warns = append(warns, "SSH listens on every network")
	}

	switch {
	case len(wideFail) > 0:
		c.Status, c.Detail = Fail, strings.Join(wideFail, "; ")
		c.Fix = "bind to SWG_MGMT_IP / SWG_DATA_IP only (never 0.0.0.0) and redeploy"
	case bothIPsUnknown:
		c.Status = Skip
		if len(warns) > 0 {
			c.Detail = ipsUnknown + "; " + strings.Join(warns, "; ")
		} else {
			c.Detail = ipsUnknown
		}
		c.Fix = "amastan status (set SWG_MGMT_IP and SWG_DATA_IP in runtime.env)"
	case len(warns) > 0:
		c.Status = Warn
		c.Detail = strings.Join(warns, "; ")
		c.Fix = "stop or rebind the extra service; LAN roles must match management vs data"
	default:
		c.Status, c.Detail = Pass, "only expected plane listeners"
	}
	return c
}

func (r *Runner) Planes() Check {
	out, err := r.Exec("ss", "-ltnH")
	if err != nil {
		return Check{ID: "ST-02", Title: "Services bound to the right network only", Status: Skip, Detail: "ss not available: " + firstLine(out, err)}
	}
	return ParseSS(out, r.MgmtIP, r.DataIP, r.AdminUIScheme)
}

// ---------- ST-08 clock ----------
func (r *Runner) Clock() Check {
	c := Check{ID: "ST-08", Title: "Clock synchronised"}
	out, err := r.Exec("timedatectl", "show", "-p", "NTPSynchronized", "--value")
	if err != nil {
		c.Status, c.Detail = Skip, "timedatectl not available"
		return c
	}
	if strings.TrimSpace(out) == "yes" {
		c.Status, c.Detail = Pass, "NTP synchronised"
		return c
	}
	c.Status, c.Detail = Warn, "clock not synchronised (licence clock guard and certificates depend on it)"
	c.Fix = "amastan network dns (NTP servers)"
	return c
}

// ---------- ST-11 disk ----------
func (r *Runner) Disk() Check {
	c := Check{ID: "ST-11", Title: "Disk space"}
	worst, notes := 0.0, []string{}
	for _, p := range r.DiskPaths {
		pct, err := r.Statfs(p)
		if err != nil {
			continue
		}
		notes = append(notes, fmt.Sprintf("%s %.0f%%", p, pct))
		if pct > worst {
			worst = pct
		}
	}
	switch {
	case len(notes) == 0:
		c.Status, c.Detail = Skip, "no filesystem readable"
	case worst > 90:
		c.Status, c.Detail, c.Fix = Fail, strings.Join(notes, ", "), "free space now: a full disk stops the gateway (2026-10-31 incident)"
	case worst > 80:
		c.Status, c.Detail, c.Fix = Warn, strings.Join(notes, ", "), "keep fewer days in Admin UI › Settings › Retention, or add disk"
	default:
		c.Status, c.Detail = Pass, strings.Join(notes, ", ")
	}
	return c
}

// ---------- ST-17 / ST-18 reachability ----------
func (r *Runner) AdminUI() Check {
	c := Check{ID: "ST-17", Title: "Admin UI reachable on the management network"}
	if r.MgmtIP == "" {
		c.Status, c.Detail = Skip, "SWG_MGMT_IP unknown"
		return c
	}
	url, err := adminUIURL(r.MgmtIP, r.AdminUIScheme)
	if err != nil {
		c.Status, c.Detail = Fail, err.Error()
		return c
	}
	client := r.HTTP
	if r.AdminUIScheme == "https" {
		source, srcErr := readAdminUICertSource(r.AdminUICert)
		if srcErr != nil {
			c.Status, c.Detail, c.Fix = Fail, srcErr.Error(), "amastan cert show"
			return c
		}
		var tlsCfg *tls.Config
		switch source {
		case "imported":
			tlsCfg, err = tlsConfigForImportedAdminUI(r.AdminUICert)
		case "ca-issued":
			tlsCfg, err = tlsConfigForCAIssuedAdminUI(r.AdminUICACert)
		default:
			c.Status, c.Detail, c.Fix = Fail, fmt.Sprintf("Admin UI certificate source marker is unknown (%q)", source), "amastan cert show"
			return c
		}
		if err != nil {
			c.Status, c.Detail, c.Fix = Fail, err.Error(), "amastan cert show"
			return c
		}
		baseTransport := http.DefaultTransport.(*http.Transport)
		if configured, ok := r.HTTP.Transport.(*http.Transport); ok {
			baseTransport = configured
		}
		transport := baseTransport.Clone()
		transport.TLSClientConfig = tlsCfg
		defer transport.CloseIdleConnections()
		client = &http.Client{Timeout: r.HTTP.Timeout, Transport: transport, CheckRedirect: r.HTTP.CheckRedirect}
	}
	resp, err := client.Get(url)
	if err != nil {
		if isAdminUICertVerifyFailure(err) {
			c.Status, c.Detail, c.Fix = Fail, errAdminUICertUnexpected.Error(), "amastan cert show"
			return c
		}
		c.Status, c.Detail, c.Fix = Fail, "no answer at "+url, "amastan restart admin-ui"
		return c
	}
	resp.Body.Close()
	if resp.StatusCode >= 500 {
		c.Status, c.Detail = Fail, fmt.Sprintf("HTTP %d", resp.StatusCode)
		return c
	}
	c.Status, c.Detail = Pass, fmt.Sprintf("%s answers (HTTP %d)", url, resp.StatusCode)
	return c
}

// testAdminUIBaseURL, when set by a _test file, replaces the built Admin UI URL
// so ST-17 can exercise a local httptest TLS server without binding :8443.
var testAdminUIBaseURL string

func adminUIURL(mgmtIP, scheme string) (string, error) {
	if testAdminUIBaseURL != "" {
		return testAdminUIBaseURL, nil
	}
	if scheme == "" {
		scheme = "http"
	}
	port, err := AdminUIPort(scheme)
	if err != nil {
		return "", err
	}
	return scheme + "://" + net.JoinHostPort(mgmtIP, port) + "/", nil
}

// AdminUIPort is the management-plane port the Admin UI answers on for a scheme:
// https → 8443 (compose/admin-ui-https.yml), http → 8080 (compose/community/appliance-services.yml).
func AdminUIPort(scheme string) (string, error) {
	switch scheme {
	case "http":
		return "8080", nil
	case "https":
		return "8443", nil
	default:
		return "", fmt.Errorf("ADMIN_UI_SCHEME must be http or https (got %q)", scheme)
	}
}

func (r *Runner) Enrol() Check {
	c := Check{ID: "ST-18", Title: "Windows agent enrolment and control plane reachable"}
	if r.DataIP == "" {
		c.Status, c.Detail = Skip, "SWG_DATA_IP unknown"
		return c
	}
	var probs []string
	resp, err := r.HTTP.Get("http://" + net.JoinHostPort(r.DataIP, "8010") + "/health")
	if err != nil {
		probs = append(probs, "enrol :8010 no answer")
	} else {
		resp.Body.Close()
		if resp.StatusCode != 200 {
			probs = append(probs, fmt.Sprintf("enrol :8010 HTTP %d", resp.StatusCode))
		}
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	// Handshake only: proves the TLS listener is up; trust is checked by the agent, not here.
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(r.DataIP, "8443"), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	if err != nil {
		probs = append(probs, "control plane :8443 TLS handshake failed")
	} else {
		conn.Close()
	}
	if len(probs) > 0 {
		c.Status, c.Detail, c.Fix = Fail, strings.Join(probs, "; "), "amastan status · docker compose restart haproxy sidecar-a"
		return c
	}
	c.Status, c.Detail = Pass, r.DataIP+":8010 (HTTP) and :8443 (TLS) answer"
	return c
}

func firstLine(out string, err error) string {
	s := strings.TrimSpace(out)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" && err != nil {
		s = err.Error()
	}
	return s
}

// HostChecks runs every box-level check.
func (r *Runner) HostChecks() []Check {
	return []Check{r.Services(), r.Planes(), r.Clock(), r.Disk(), r.DiskEncryption(), r.AdminUI(), r.Enrol()}
}

// RunningAsRoot is used to pick the state directory.
func RunningAsRoot() bool { return os.Geteuid() == 0 }
