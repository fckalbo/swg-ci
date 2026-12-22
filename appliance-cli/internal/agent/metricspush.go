package agent

// W9-2 metrics push (docs/design/w9-2-metrics-export.md §4.3, §4.6): the same PUT
// /v1/metrics/remote-write as the Python host-agent serves on the HA lab. The sidecar sends the full
// desired state; the agent checks every destination first, writes the secret files (0600, owned by
// the prom image's nobody), writes agent.yml, removes the files of destinations no longer listed and
// starts, reloads or stops the metrics-push service (amastan-priv metrics-push start|reload|stop).
// The body (tokens, CA PEMs) is never logged or echoed; a refusal names the field only.
//
// The data subnet is the interface prefix holding SWG_DATA_IP plus its /32 (net.InterfaceAddrs); the
// reply reports it (data_cidrs) so the sidecar refuses it before calling an agent (ruling R5 item 7).
// A folder of the tree that is a link is refused; the tree is 0700, owned by nobody (R5 item 3).
//
// The URL rule is the sidecar's (sidecar/app/metrics_custody.py), held to the shared cases in
// sidecar/tests/fixtures/w9_2_url_custody_cases.json.
// TODO(W9-2 follow-up, after feat/w9-4-idp-broker merges): the embedded-IPv4 set of
// sidecar/app/identity/broker_host.py (compatible, SIIT, NAT64, 6to4, Teredo, ISATAP) here too.

import (
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	// DefaultMetricsPushDir is the host folder mounted read-only at /etc/prometheus in metrics-push.
	DefaultMetricsPushDir = "/var/lib/amastan/metrics-push"
	metricsPushRoute      = "/v1/metrics/remote-write"
	metricsPushMaxBody    = 64 << 10
	metricsPushMaxDests   = 16
	// uid/gid of nobody in the pinned prom/prometheus image (read offline with id, design fact 5).
	metricsPushNobodyUID = 65534
	metricsPushNobodyGID = 65534
	metricsSecretsInPod  = "/etc/prometheus/secrets/remote_write/"
	metricsFederateFrom  = "swg-prometheus:9090"
)

//go:embed metrics_push_profiles.json
var metricsPushProfilesJSON []byte

var (
	metricsPushName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// The same patterns as sidecar/app/proxy_dest_guard.py (NUMERIC_HOST / CANONICAL_IPV4).
	metricsNumericHost   = regexp.MustCompile(`^(?:0[xX][0-9a-fA-F]+|\d+)(?:\.(?:0[xX][0-9a-fA-F]+|\d+)){0,3}$`)
	metricsCanonicalIPv4 = regexp.MustCompile(`^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$`)
	metricsFixedRefused  = mustPrefixes("127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "::1/128", "::/128", "fe80::/10")
	// The appliance's Docker pools and fixed compose subnets (as metrics_custody.DOCKER_CIDRS).
	metricsDockerRefused = mustPrefixes(
		"172.17.0.0/16", "172.18.0.0/15", "172.20.0.0/14", "172.24.0.0/14", "172.28.0.0/15",
		"172.30.128.0/17", "172.31.128.0/17", "10.213.80.0/24", "172.30.0.0/24", "172.31.1.0/28",
		"172.31.2.0/29", "172.31.3.0/29", "172.31.4.0/28",
	)
	metricsPushMu sync.Mutex
)

type metricsPushBody struct {
	Enabled      *bool             `json:"enabled"`
	Destinations []metricsPushDest `json:"destinations"`
}

type metricsPushDest struct {
	Name    string  `json:"name"`
	URL     string  `json:"url"`
	Profile string  `json:"profile,omitempty"`
	CAPEM   *string `json:"ca_pem,omitempty"`
	Token   *string `json:"token,omitempty"`
}

type metricsProfiles struct {
	Push   map[string][]string `json:"push"`
	Labels map[string][]string `json:"labels"`
}

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func loadMetricsProfiles() (metricsProfiles, error) {
	var p metricsProfiles
	if err := json.Unmarshal(metricsPushProfilesJSON, &p); err != nil || len(p.Push) == 0 {
		return p, errors.New("metrics push profiles unreadable")
	}
	return p, nil
}

// MetricsPushAction is the stop rule (§4.6): start, reload, stop, or "" for nothing.
func MetricsPushAction(enabled bool, nDestinations int, running bool) string {
	switch {
	case enabled && nDestinations > 0 && running:
		return "reload"
	case enabled && nDestinations > 0:
		return "start"
	case running:
		return "stop"
	}
	return ""
}

func inPrefixes(a netip.Addr, set []netip.Prefix) bool {
	for _, p := range set {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// metricsURLRefused returns why raw may not be a remote_write destination, or "".
func metricsURLRefused(raw string, data []netip.Prefix) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Port() != "" && !validPort(u.Port()) {
		return "not a valid URL"
	}
	if u.Scheme != "https" {
		return "only https:// destinations"
	}
	host := strings.ToLower(strings.TrimRight(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return "no host"
	}
	if u.User != nil {
		return "credentials in the URL"
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "loopback name"
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		if metricsNumericHost.MatchString(host) && !metricsCanonicalIPv4.MatchString(host) {
			return "non-canonical numeric address"
		}
		return ""
	}
	addr = addr.Unmap().WithZone("")
	switch {
	case inPrefixes(addr, metricsFixedRefused):
		return "loopback, unspecified or link-local address"
	case inPrefixes(addr, data):
		return "data-plane address"
	case inPrefixes(addr, metricsDockerRefused):
		return "appliance container address"
	}
	return ""
}

func validPort(p string) bool {
	if len(p) == 0 || len(p) > 5 {
		return false
	}
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n > 0 && n < 65536
}

func validCAPEM(text string) bool {
	rest := []byte(text)
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		found = true
	}
	return found
}

// RuntimeDataPrefixes reads SWG_DATA_IP from runtime.env and the prefix of the interface holding it:
// a destination on the data subnet is refused. No SWG_DATA_IP: none. Interfaces unreadable: an error
// (the PUT is refused, fail closed).
func RuntimeDataPrefixes(path string) ([]netip.Prefix, error) {
	vars, err := stackenv.ParseDotenv(path)
	if err != nil {
		return nil, nil
	}
	ip := strings.TrimSpace(vars["SWG_DATA_IP"])
	if _, err := netip.ParseAddr(ip); err != nil {
		return nil, nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, errors.New("cannot read the data interface")
	}
	return DataPrefixesFrom(ip, addrs), nil
}

// DataPrefixesFrom is SWG_DATA_IP as a /32 (/128) plus the prefix of each interface address equal to it.
func DataPrefixesFrom(dataIP string, addrs []net.Addr) []netip.Prefix {
	a, err := netip.ParseAddr(strings.TrimSpace(dataIP))
	if err != nil {
		return nil
	}
	a = a.Unmap().WithZone("")
	out := []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
	for _, x := range addrs {
		n, ok := x.(*net.IPNet)
		if !ok {
			continue
		}
		ia, ok := netip.AddrFromSlice(n.IP)
		ones, bits := n.Mask.Size()
		if !ok || bits == 0 || ia.Unmap() != a {
			continue
		}
		p := netip.PrefixFrom(a, ones).Masked()
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// metricsPushCheck is every refusal that needs no file system (name, URL, profile, secrets shape).
func (s *Server) metricsPushCheck(b *metricsPushBody, prof metricsProfiles, data []netip.Prefix) error {
	if b.Enabled == nil {
		return errors.New("enabled: required")
	}
	if len(b.Destinations) > metricsPushMaxDests {
		return fmt.Errorf("destinations: at most %d", metricsPushMaxDests)
	}
	seen := map[string]bool{}
	for i := range b.Destinations {
		d := &b.Destinations[i]
		if !metricsPushName.MatchString(d.Name) {
			return errors.New("name: lower-case letters, digits and '-' only (max 63)")
		}
		if seen[d.Name] {
			return errors.New("name: listed twice")
		}
		seen[d.Name] = true
		if why := metricsURLRefused(d.URL, data); why != "" {
			return errors.New("url refused: " + why)
		}
		if d.Profile == "" {
			d.Profile = "operations"
		}
		if _, ok := prof.Push[d.Profile]; !ok {
			return errors.New("profile: operations or blocks_incidents")
		}
		if (d.Token == nil) != (d.CAPEM == nil) {
			return errors.New("token and ca_pem: both or neither")
		}
		if d.Token != nil {
			if strings.TrimSpace(*d.Token) == "" {
				return errors.New("token: required")
			}
			if !validCAPEM(*d.CAPEM) {
				return errors.New("ca_pem: not a PEM certificate")
			}
		}
	}
	return nil
}

// metricsSecretTarget is name+suffix in the secrets folder; never through a symlink, never outside it.
func metricsSecretTarget(dir, name, suffix string) (string, error) {
	p := filepath.Join(dir, name+suffix)
	if filepath.Dir(p) != filepath.Clean(dir) {
		return "", errors.New("name: outside the secrets folder")
	}
	if st, err := os.Lstat(p); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("name: the secret file is a link")
	}
	return p, nil
}

func (s *Server) metricsChown(path string) error {
	if s.cfg.MetricsPushChown != nil {
		return s.cfg.MetricsPushChown(path, metricsPushNobodyUID, metricsPushNobodyGID)
	}
	return os.Lchown(path, metricsPushNobodyUID, metricsPushNobodyGID)
}

// metricsWriteFile: temp file O_EXCL|O_NOFOLLOW in the same folder, 0600, owner nobody, fsync, rename.
func (s *Server) metricsWriteFile(path string, data []byte) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Chmod(0o600)
	}
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	return s.metricsChown(path)
}

func metricsRelabel(profile string, prof metricsProfiles) []map[string]any {
	names := prof.Push[profile]
	labelSet := map[string]bool{"__name__": true}
	keep := make([]string, 0, len(names))
	for _, n := range names {
		keep = append(keep, regexp.QuoteMeta(n))
		for _, l := range prof.Labels[n] {
			if l != "instance" {
				labelSet[l] = true
			}
		}
	}
	labels := make([]string, 0, len(labelSet))
	for l := range labelSet {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for i, l := range labels {
		labels[i] = regexp.QuoteMeta(l)
	}
	return []map[string]any{
		{"action": "keep", "source_labels": []string{"__name__"}, "regex": strings.Join(keep, "|")},
		{"action": "labeldrop", "regex": "instance"},
		{"action": "labelkeep", "regex": strings.Join(labels, "|")},
	}
}

// metricsAgentConfig is the agent.yml of render_agent_config (JSON, which Prometheus reads as YAML).
func metricsAgentConfig(dests []metricsPushDest, prof metricsProfiles) ([]byte, error) {
	union := map[string]bool{}
	rw := make([]map[string]any, 0, len(dests))
	for _, d := range dests {
		for _, n := range prof.Push[d.Profile] {
			union[n] = true
		}
		rw = append(rw, map[string]any{
			"name":                  d.Name,
			"url":                   d.URL,
			"follow_redirects":      false,
			"authorization":         map[string]any{"type": "Bearer", "credentials_file": metricsSecretsInPod + d.Name + ".token"},
			"tls_config":            map[string]any{"ca_file": metricsSecretsInPod + d.Name + ".ca.pem", "min_version": "TLS12"},
			"write_relabel_configs": metricsRelabel(d.Profile, prof),
		})
	}
	names := make([]string, 0, len(union))
	for n := range union {
		names = append(names, n)
	}
	sort.Strings(names)
	match := make([]string, 0, len(names))
	for _, n := range names {
		match = append(match, `{__name__="`+n+`"}`)
	}
	doc := map[string]any{
		"global": map[string]any{"scrape_interval": "30s"},
		"scrape_configs": []any{map[string]any{
			"job_name":       "amastan-federate",
			"metrics_path":   "/federate",
			"honor_labels":   true,
			"params":         map[string]any{"match[]": match},
			"static_configs": []any{map[string]any{"targets": []string{metricsFederateFrom}}},
		}},
		"remote_write": rw,
	}
	return json.MarshalIndent(doc, "", " ")
}

func (s *Server) metricsPush(w http.ResponseWriter, r *http.Request) {
	var body metricsPushBody
	if err := decodeBody(r, &body); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	prof, err := loadMetricsProfiles()
	if err != nil {
		writeDetail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var data []netip.Prefix
	if s.cfg.DataPrefixes != nil {
		if data, err = s.cfg.DataPrefixes(); err != nil {
			writeDetail(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	}
	if err := s.metricsPushCheck(&body, prof, data); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.cfg.MetricsPushDir == "" || s.cfg.MetricsPushRun == nil || s.cfg.MetricsPushRunning == nil {
		writeDetail(w, http.StatusServiceUnavailable, "metrics push is not available on this appliance")
		return
	}
	metricsPushMu.Lock()
	defer metricsPushMu.Unlock()
	state, names, code, err := s.metricsPushApply(body, prof)
	if err != nil {
		s.cfg.Logf("amastan-agent: metrics push refused or failed (%d)", code)
		writeDetail(w, code, err.Error())
		return
	}
	cidrs := make([]string, 0, len(data))
	for _, p := range data {
		cidrs = append(cidrs, p.String())
	}
	writeJSON(w, http.StatusOK, map[string]any{"state": state, "destinations": names, "data_cidrs": cidrs})
}

func (s *Server) metricsPushApply(body metricsPushBody, prof metricsProfiles) (string, []string, int, error) {
	base := filepath.Clean(s.cfg.MetricsPushDir)
	secrets := filepath.Join(base, "secrets", "remote_write")
	keep := map[string]bool{}
	names := make([]string, 0, len(body.Destinations))
	for _, d := range body.Destinations {
		tok, err := metricsSecretTarget(secrets, d.Name, ".token")
		if err != nil {
			return "", nil, http.StatusBadRequest, err
		}
		ca, err := metricsSecretTarget(secrets, d.Name, ".ca.pem")
		if err != nil {
			return "", nil, http.StatusBadRequest, err
		}
		if d.Token == nil {
			for _, p := range []string{tok, ca} {
				if st, err := os.Lstat(p); err != nil || !st.Mode().IsRegular() {
					return "", nil, http.StatusBadRequest, errors.New("destination: no secret files on this host; add it again")
				}
			}
		}
		keep[filepath.Base(tok)], keep[filepath.Base(ca)] = true, true
		names = append(names, d.Name)
	}
	unavailable := errors.New("metrics push files could not be written")
	for _, dir := range []string{base, filepath.Join(base, "secrets"), secrets} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", nil, http.StatusServiceUnavailable, unavailable
		}
		if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
			return "", nil, http.StatusBadRequest, errors.New("secrets: the folder is a link")
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return "", nil, http.StatusServiceUnavailable, unavailable
		}
		if err := s.metricsChown(dir); err != nil {
			return "", nil, http.StatusServiceUnavailable, unavailable
		}
	}
	running := s.cfg.MetricsPushRunning()
	for _, d := range body.Destinations {
		if d.Token == nil {
			continue
		}
		tok, _ := metricsSecretTarget(secrets, d.Name, ".token")
		ca, _ := metricsSecretTarget(secrets, d.Name, ".ca.pem")
		if s.metricsWriteFile(ca, []byte(*d.CAPEM)) != nil || s.metricsWriteFile(tok, []byte(*d.Token)) != nil {
			return "", nil, http.StatusServiceUnavailable, unavailable
		}
	}
	if entries, err := os.ReadDir(secrets); err == nil {
		for _, e := range entries {
			if !keep[e.Name()] && !strings.HasPrefix(e.Name(), ".") {
				_ = os.Remove(filepath.Join(secrets, e.Name()))
			}
		}
	}
	cfgPath := filepath.Join(base, "agent.yml")
	if len(body.Destinations) > 0 {
		doc, err := metricsAgentConfig(body.Destinations, prof)
		if err != nil || s.metricsWriteFile(cfgPath, append(doc, '\n')) != nil {
			return "", nil, http.StatusServiceUnavailable, unavailable
		}
	} else if st, err := os.Lstat(cfgPath); err == nil && st.Mode().IsRegular() {
		_ = os.Remove(cfgPath)
	}
	action := MetricsPushAction(*body.Enabled, len(body.Destinations), running)
	if action != "" {
		if err := s.cfg.MetricsPushRun(action); err != nil {
			return "", nil, http.StatusServiceUnavailable, errors.New("metrics-push service change failed")
		}
	}
	s.cfg.Logf("amastan-agent: metrics push %q, %d destination(s)", action, len(names))
	state := "stopped"
	if action == "start" || action == "reload" || (action == "" && running) {
		state = "running"
	}
	return state, names, http.StatusOK, nil
}
