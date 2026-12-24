package agent

// W9-6 §5.2 (built images): "Use my monitoring". PUT /v1/monitoring/own {"own_monitoring": bool}, the
// same route the Python host-agent serves on the HA lab (sidecar/tests/test_w9_6_host_agent_route_parity.py).
// The body never names a service: amastan-priv own-monitoring on|off asks the module resolver what to
// stop or start and keeps SWG_OWN_MONITORING in the stack .env. Prometheus and Alertmanager are never
// stopped (founder D9). Ruling Q3: when the operator's module list names obs_full the switch is refused
// (409, OwnMonitoringConflict), never overridden.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

const (
	ownMonitoringRoute   = "/v1/monitoring/own"
	ownMonitoringMaxBody = 1 << 10
	// OwnMonitoringConflict is the Q3 refusal, word for word as in sidecar/app/own_monitoring.py and
	// host-agent/swg_host_agent/own_monitoring_ops.py.
	OwnMonitoringConflict = "Use my monitoring (SWG_OWN_MONITORING) cannot be on while the operator's module list (--modules or /etc/amastan/modules.yaml) names obs_full. Remove obs_full from that list first, or leave Use my monitoring off. Nothing changed."
)

// ErrOwnMonitoringConflict is what Config.OwnMonitoringRun returns for the Q3 refusal.
var ErrOwnMonitoringConflict = errors.New("own monitoring: the operator's module list names obs_full")

var (
	ownMonitoringMu    sync.Mutex
	ownMonitoringName  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	ownMonitoringNever = map[string]bool{"prometheus_ha": true, "alertmanager": true}
)

// OwnMonitoringResult is what the switch stopped or started.
type OwnMonitoringResult struct {
	Stopped []string `json:"stopped"`
	Started []string `json:"started"`
}

type ownMonitoringBody struct {
	OwnMonitoring *bool `json:"own_monitoring"`
}

type ownMonitoringReply struct {
	State   string   `json:"state"`
	Stopped []string `json:"stopped"`
	Started []string `json:"started"`
}

func ownState(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func (r OwnMonitoringResult) check() error {
	for _, list := range [][]string{r.Stopped, r.Started} {
		for _, n := range list {
			if ownMonitoringNever[n] {
				return errors.New("own monitoring: Prometheus or Alertmanager in the result")
			}
			if !ownMonitoringName.MatchString(n) {
				return errors.New("own monitoring: unexpected service name")
			}
		}
	}
	return nil
}

// ParseOwnMonitoringReply reads amastan-priv own-monitoring's stdout: its last line is
// {"state","stopped","started"}, the state the switch was asked for, never Prometheus or Alertmanager.
func ParseOwnMonitoringReply(on bool, stdout []byte) (OwnMonitoringResult, error) {
	lines := strings.Split(strings.TrimSpace(string(stdout)), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	dec := json.NewDecoder(strings.NewReader(last))
	dec.DisallowUnknownFields()
	var r ownMonitoringReply
	if last == "" || dec.Decode(&r) != nil {
		return OwnMonitoringResult{}, errors.New("own monitoring: unexpected reply from amastan-priv")
	}
	if r.State != ownState(on) || r.Stopped == nil || r.Started == nil {
		return OwnMonitoringResult{}, errors.New("own monitoring: amastan-priv reports another state")
	}
	res := OwnMonitoringResult{Stopped: r.Stopped, Started: r.Started}
	if err := res.check(); err != nil {
		return OwnMonitoringResult{}, err
	}
	return res, nil
}

func (s *Server) ownMonitoring(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeDetail(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		writeDetail(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var body ownMonitoringBody
	if err := dec.Decode(&body); err != nil || dec.More() || body.OwnMonitoring == nil {
		writeDetail(w, http.StatusBadRequest, "body: {own_monitoring: true|false}")
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeDetail(w, http.StatusBadRequest, "body: {own_monitoring: true|false}")
		return
	}
	if s.cfg.OwnMonitoringRun == nil {
		writeDetail(w, http.StatusServiceUnavailable, "use my monitoring is not available on this appliance")
		return
	}
	on := *body.OwnMonitoring
	ownMonitoringMu.Lock()
	defer ownMonitoringMu.Unlock()
	res, err := s.cfg.OwnMonitoringRun(on)
	if errors.Is(err, ErrOwnMonitoringConflict) {
		s.cfg.Logf("amastan-agent: own monitoring refused: the operator's module list names obs_full")
		writeDetail(w, http.StatusConflict, OwnMonitoringConflict)
		return
	}
	if err == nil {
		err = res.check()
	}
	if err != nil {
		s.cfg.Logf("amastan-agent: own monitoring %s failed", ownState(on))
		writeDetail(w, http.StatusServiceUnavailable, "use my monitoring unavailable")
		return
	}
	if res.Stopped == nil {
		res.Stopped = []string{}
	}
	if res.Started == nil {
		res.Started = []string{}
	}
	writeJSON(w, http.StatusOK, ownMonitoringReply{State: ownState(on), Stopped: res.Stopped, Started: res.Started})
}
