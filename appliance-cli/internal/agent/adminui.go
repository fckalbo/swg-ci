package agent

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// HTTPSPort is where compose/admin-ui-https.yml publishes the Admin UI.
const HTTPSPort = "8443"

// certWarnDays matches the cert-rotator's warn band (LEAF_WARN_DAYS, docker-compose.yml;
// scripts/runtime/certmgmt/ca_store.py). Its leaves live 30 days and renew at 7, so a
// 30-day band would call every fresh certificate "approaching expiry".
const certWarnDays = 21

const (
	msgHTTPSOnly = "This appliance serves the Admin UI over HTTPS only. There is no HTTP mode."
	msgNameBusy  = "An Admin UI name change is already running."
	msgBadName   = "Admin UI name must look like swg or swg.example.com, or be empty to use the management IP."
)

type certInfo struct {
	Present     bool     `json:"present"`
	Source      string   `json:"source"`
	Health      string   `json:"health"`
	DaysLeft    *float64 `json:"days_left"`
	NotAfter    string   `json:"not_after,omitempty"`
	DNSNames    []string `json:"dns_names,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
}

type nameChange struct {
	Running    bool   `json:"running"`
	Target     string `json:"target,omitempty"`
	Error      string `json:"error,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
}

type adminUIStatus struct {
	Profile        string     `json:"profile"`
	Scheme         string     `json:"scheme"`
	HTTPSOnly      bool       `json:"https_only"`
	HatchSupported bool       `json:"hatch_supported"`
	HatchExpiresAt *string    `json:"hatch_expires_at"`
	HTTPSServing   bool       `json:"https_serving"`
	HTTPSURL       string     `json:"https_url"`
	AdminName      string     `json:"admin_name"`
	MgmtIP         string     `json:"mgmt_ip"`
	Cert           certInfo   `json:"cert"`
	NameChange     nameChange `json:"name_change"`
	OK             bool       `json:"ok"`
}

func (s *Server) runtimeVars() (mgmtIP, name string) {
	vars, err := stackenv.ParseDotenv(s.cfg.RuntimeEnv)
	if err != nil {
		return "", ""
	}
	return strings.TrimSpace(vars["SWG_MGMT_IP"]), strings.TrimSpace(vars[stackenv.AdminNameKey])
}

func httpsURL(host string) string {
	if host == "" {
		return ""
	}
	return "https://" + net.JoinHostPort(host, HTTPSPort) + "/"
}

func (s *Server) status() adminUIStatus {
	mgmtIP, name := s.runtimeVars()
	host := name
	if host == "" {
		host = mgmtIP
	}
	st := adminUIStatus{
		Profile:   Profile,
		Scheme:    "https",
		HTTPSOnly: true,
		HTTPSURL:  httpsURL(host),
		AdminName: name,
		MgmtIP:    mgmtIP,
		Cert:      readCert(s.cfg.CertPath, s.cfg.Now()),
		OK:        true,
	}
	if mgmtIP != "" && s.cfg.ProbeHTTPS != nil {
		st.HTTPSServing = s.cfg.ProbeHTTPS(mgmtIP)
	}
	s.mu.Lock()
	st.NameChange = nameChange{Running: s.nameRunning, Target: s.nameTarget, Error: s.nameErr, FinishedAt: s.nameDoneAt}
	s.mu.Unlock()
	return st
}

func (s *Server) adminUIStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.status())
}

// adminUIScheme accepts the lab request shape. HTTPS is already the only
// scheme, so {"scheme":"https"} is a no-op; HTTP and the timed hatch are refused.
func (s *Server) adminUIScheme(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Scheme     *string  `json:"scheme"`
		HatchHours *float64 `json:"hatch_hours"`
		Confirm    bool     `json:"confirm"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.HatchHours != nil || body.Scheme == nil || strings.ToLower(strings.TrimSpace(*body.Scheme)) != "https" {
		writeDetail(w, http.StatusBadRequest, msgHTTPSOnly)
		return
	}
	writeJSON(w, http.StatusOK, s.status())
}

// adminUIName starts an Admin UI name change. The change restarts the stack,
// sidecar included, so it runs in the background and the reply comes first.
func (s *Server) adminUIName(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name *string `json:"name"`
	}
	if err := decodeBody(r, &body); err != nil || body.Name == nil {
		writeDetail(w, http.StatusBadRequest, "name is required (empty removes it)")
		return
	}
	raw := strings.TrimSpace(*body.Name)
	if raw != "" && !stackenv.ValidAdminName(raw) {
		writeDetail(w, http.StatusBadRequest, msgBadName)
		return
	}
	name := stackenv.NormalizeAdminName(raw)
	mgmtIP, current := s.runtimeVars()
	host := name
	if host == "" {
		host = mgmtIP
	}
	reply := map[string]any{"admin_name": name, "https_url": httpsURL(host)}
	if name == stackenv.NormalizeAdminName(current) {
		reply["changed"] = false
		writeJSON(w, http.StatusOK, reply)
		return
	}
	if s.cfg.SetAdminName == nil {
		writeDetail(w, http.StatusServiceUnavailable, "name change unavailable")
		return
	}
	s.mu.Lock()
	if s.nameRunning {
		s.mu.Unlock()
		writeDetail(w, http.StatusConflict, msgNameBusy)
		return
	}
	s.nameRunning, s.nameTarget, s.nameErr, s.nameDoneAt = true, name, "", ""
	s.mu.Unlock()
	s.cfg.Logf("admin-ui name change to %q started", name)
	go s.runNameChange(name)
	reply["changed"] = true
	reply["accepted"] = true
	writeJSON(w, http.StatusAccepted, reply)
}

func (s *Server) runNameChange(name string) {
	err := s.cfg.SetAdminName(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nameRunning = false
	s.nameDoneAt = s.cfg.Now().UTC().Format(time.RFC3339)
	if err != nil {
		s.nameErr = err.Error()
		s.cfg.Logf("admin-ui name change to %q failed: %v", name, err)
		return
	}
	s.cfg.Logf("admin-ui name change to %q done", name)
}

// readCert reports the Admin UI certificate without exposing the key.
func readCert(path string, now time.Time) certInfo {
	missing := certInfo{Source: "missing", Health: "missing"}
	if path == "" {
		return missing
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return missing
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return certInfo{Present: true, Source: certSource(path), Health: "unreadable"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return certInfo{Present: true, Source: certSource(path), Health: "unreadable"}
	}
	days := float64(int(cert.NotAfter.Sub(now).Hours()/24*10)) / 10
	health := "healthy"
	switch {
	case days <= 0:
		health = "expired"
	case days <= certWarnDays:
		health = "approaching_expiry"
	}
	info := certInfo{
		Present:  true,
		Source:   certSource(path),
		Health:   health,
		DaysLeft: &days,
		NotAfter: cert.NotAfter.UTC().Format(time.RFC3339),
		DNSNames: cert.DNSNames,
	}
	for _, ip := range cert.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	return info
}

// certSource reads the marker the cert-rotator writes next to the certificate
// (scripts/runtime/certmgmt/admin_ui.py CERT_SOURCE_MARKER).
func certSource(certPath string) string {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(certPath), ".admin-ui-cert-source"))
	if err == nil {
		if v := strings.ToLower(strings.TrimSpace(string(raw))); v == "imported" || v == "ca-issued" {
			return v
		}
	}
	return "ca-issued"
}
