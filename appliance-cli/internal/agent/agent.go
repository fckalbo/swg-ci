// Package agent is the R1 host agent: a small root service on a Unix socket that
// lets the Admin UI's backend (sidecar-a) read and change the few host settings
// R1 allows from the Admin UI. It speaks the subset of the lab host-agent API
// that sidecar/app/preferences_*.py call, and nothing else: no network apply,
// no plain-HTTP Admin UI, no SSH passwords. Changes go through amastan-priv
// (the same allowlisted verbs the console uses) or the break-glass package.
package agent

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskusage"
)

// TokenHeader is the header sidecar/app/host_agent_client.py sends.
const TokenHeader = "X-SWG-Host-Agent-Token"

// Profile tells the Admin UI and the CLI which controls this agent supports.
const Profile = "r1"

const (
	maxBodyBytes       = 16 << 10
	mutationsPerMinute = 12
)

// Config holds the agent's paths and the host operations, so tests can replace them.
type Config struct {
	Token      string // required; every request must carry it
	RuntimeEnv string // /etc/amastan/runtime.env (SWG_MGMT_IP, SWG_ADMIN_FQDN)
	CertPath   string // Admin UI certificate written by the cert-rotator

	Now          func() time.Time
	SetAdminName func(name string) error // amastan-priv admin-name-set; "" removes the name
	ProbeHTTPS   func(host string) bool
	SSHStatus    func(now time.Time) (*breakglass.StatusReport, error)
	SSHRevoke    func() error
	// SSHInstall installs a vendor-signed bundle (breakglass.InstallBundleData).
	SSHInstall  func(bundle, sig []byte) error
	ApplianceID func() string
	// DiskUsage measures the appliance's volumes for System › Health (diskusage.Collector).
	DiskUsage func() diskusage.Report
	// GrowRoot runs amastan-priv grow-root ("Use new disk space").
	GrowRoot func() error
	// NodeFacts reads Health's node facts (disk encryption, clock, images, version; HostNodeFacts).
	NodeFacts func() NodeFacts
	Logf      func(format string, args ...any)
}

// Server serves the agent API.
type Server struct {
	cfg Config

	mu          sync.Mutex
	nameRunning bool
	nameTarget  string
	nameErr     string
	nameDoneAt  string
	growRunning bool
	growErr     string
	growDoneAt  string
	mutations   []time.Time
}

// New returns a server for cfg. A Config without a token refuses every request.
func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Server{cfg: cfg}
}

// Handler returns the HTTP handler for the Unix socket.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /v1/admin-ui/status", s.adminUIStatus)
	mux.HandleFunc("PUT /v1/admin-ui/scheme", s.adminUIScheme)
	mux.HandleFunc("PUT /v1/admin-ui/name", s.adminUIName)
	mux.HandleFunc("GET /v1/ssh/status", s.sshStatus)
	mux.HandleFunc("PUT /v1/ssh/mode", s.sshMode)
	mux.HandleFunc("POST /v1/ssh/bundle", s.sshBundle)
	mux.HandleFunc("POST /v1/ssh/password", s.sshPassword)
	mux.HandleFunc("GET /v1/disk/usage", s.diskUsage)
	mux.HandleFunc("GET /v1/node-facts", s.nodeFacts)
	mux.HandleFunc("POST /v1/priv/grow-root", s.growRoot)
	return s.guard(mux)
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(TokenHeader)
		if s.cfg.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Token)) != 1 {
			writeDetail(w, http.StatusUnauthorized, "host agent token required")
			return
		}
		if r.Method != http.MethodGet {
			if !s.allowMutation() {
				writeDetail(w, http.StatusTooManyRequests, "too many changes; wait a minute")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowMutation() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	kept := s.mutations[:0]
	for _, t := range s.mutations {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	s.mutations = kept
	if len(s.mutations) >= mutationsPerMinute {
		return false
	}
	s.mutations = append(s.mutations, now)
	return true
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "profile": Profile})
}

// decodeBody reads a JSON object into dst; an empty body is an error.
func decodeBody(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("empty body")
		}
		return fmt.Errorf("invalid JSON")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeDetail answers with {"detail": msg}, the shape the sidecar forwards.
func writeDetail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"detail": msg})
}
