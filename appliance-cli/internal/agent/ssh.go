package agent

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
)

const (
	msgSSHOpenNeedsBundle = "Support access opens only with a vendor-signed bundle for this appliance: upload it on this page or install it from a USB stick on the console."
	msgNoSSHPassword      = "This appliance has no SSH password login."
)

type sshStatus struct {
	Profile           string   `json:"profile"`
	Mode              string   `json:"mode"` // off | breakglass
	Modes             []string `json:"modes"`
	Open              bool     `json:"open"`
	PasswordSupported bool     `json:"password_supported"`
	PasswordSet       bool     `json:"password_set"`
	BreakglassUntil   *string  `json:"breakglass_expires_at"`
	CaseID            string   `json:"case_id,omitempty"`
	ApplianceID       string   `json:"appliance_id,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
	RecentAudit       []string `json:"recent_audit,omitempty"`
}

const auditLinesShown = 5

func (s *Server) readSSH() (sshStatus, error) {
	st := sshStatus{
		Profile: Profile,
		Mode:    "off",
		Modes:   []string{"off"},
	}
	if s.cfg.ApplianceID != nil {
		st.ApplianceID = s.cfg.ApplianceID()
	}
	if s.cfg.SSHStatus == nil {
		return st, nil
	}
	rep, err := s.cfg.SSHStatus(s.cfg.Now())
	if err != nil {
		return st, err
	}
	if rep.Active {
		until := rep.NotAfter
		st.Mode, st.Open, st.BreakglassUntil, st.CaseID = "breakglass", true, &until, rep.CaseID
	}
	st.Warnings = rep.Warnings
	if n := len(rep.RecentAudit); n > auditLinesShown {
		st.RecentAudit = rep.RecentAudit[n-auditLinesShown:]
	} else {
		st.RecentAudit = rep.RecentAudit
	}
	return st, nil
}

func (s *Server) sshStatus(w http.ResponseWriter, _ *http.Request) {
	st, err := s.readSSH()
	if err != nil {
		s.cfg.Logf("support access status: %v", err)
		writeDetail(w, http.StatusServiceUnavailable, "support access status unavailable")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// sshMode closes vendor support access. Opening it is not an Admin UI action:
// it needs a bundle signed by the vendor for this appliance.
func (s *Server) sshMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode  string   `json:"mode"`
		Hours *float64 `json:"hours"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.ToLower(strings.TrimSpace(body.Mode)) != "off" {
		writeDetail(w, http.StatusBadRequest, msgSSHOpenNeedsBundle)
		return
	}
	if s.cfg.SSHRevoke != nil {
		if err := s.cfg.SSHRevoke(); err != nil && !errors.Is(err, breakglass.ErrNoActiveBundle) {
			s.cfg.Logf("support access close failed: %v", err)
			writeDetail(w, http.StatusServiceUnavailable, "could not close support access: "+err.Error())
			return
		}
	}
	s.cfg.Logf("support access closed from the Admin UI")
	s.sshStatus(w, r)
}

// Bundle upload limits (the request body is capped at maxBodyBytes as well).
const (
	maxBundleJSON = 8 << 10
	maxBundleSig  = 256
)

// sshBundle opens vendor support access with a bundle the customer uploaded
// in the Admin UI. The checks are break-glass install's: signature, this
// appliance's id, window, nonce, management address.
func (s *Server) sshBundle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Bundle    string `json:"bundle"`
		Signature string `json:"signature"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeDetail(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Bundle == "" || body.Signature == "" {
		writeDetail(w, http.StatusBadRequest, "both the bundle (.json) and its signature (.sig) are required")
		return
	}
	if len(body.Bundle) > maxBundleJSON || len(body.Signature) > maxBundleSig {
		writeDetail(w, http.StatusRequestEntityTooLarge, "file too large to be a support bundle")
		return
	}
	if s.cfg.SSHInstall == nil {
		writeDetail(w, http.StatusServiceUnavailable, "support access install unavailable")
		return
	}
	if err := s.cfg.SSHInstall([]byte(body.Bundle), []byte(body.Signature)); err != nil {
		if breakglass.IsRefusal(err) {
			s.cfg.Logf("support bundle refused: %v", err)
			writeDetail(w, http.StatusBadRequest, breakglass.Describe(err))
			return
		}
		s.cfg.Logf("support bundle install failed: %v", err)
		writeDetail(w, http.StatusServiceUnavailable, "could not open support access: "+err.Error())
		return
	}
	s.cfg.Logf("support access opened from an Admin UI upload")
	s.sshStatus(w, r)
}

func (s *Server) sshPassword(w http.ResponseWriter, _ *http.Request) {
	writeDetail(w, http.StatusBadRequest, msgNoSSHPassword)
}
