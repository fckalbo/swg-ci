package agent

// W9-4: company identity provider (Keycloak brokering), host side, on the packed appliance.
//
// The same three routes, payloads and messages as the lab host agent
// (host-agent/swg_host_agent/app.py + broker_ops.py), so sidecar/app/admin_keycloak_broker.py and
// sidecar/app/directory_sync/reachability.py do not change with the layout
// (sidecar/tests/test_w9_4_host_agent_route_parity.py):
//
//   - POST /v1/priv/keycloak-broker-apply: stage the request as req-<revision>.json (it carries the
//     client secret) and run amastan-priv keycloak-broker-apply <file>;
//   - POST /v1/priv/keycloak-broker-test: test-<revision>.json, never a secret (refused if it has
//     one), amastan-priv keycloak-broker-test <file>;
//   - GET /v1/net/mgmt-egress: W9-1e's /run/amastan/egress/mgmt-egress.json (the host firewall's
//     file, update.MgmtEgressStateLogical), read-only.
//
// The staging folder is 0700 and the file 0600, created exclusively and never through a link; the
// file is deleted after the run, on success and on failure. The answer and the log never carry the
// secret, even when the helper echoes it. keycloak-init re-validates every field.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// Default paths on the appliance (amastan-priv accepts only files under the staging folder).
const (
	DefaultBrokerStagingDir = "/run/amastan/keycloak-broker"
	DefaultMgmtEgressState  = "/run/amastan/egress/mgmt-egress.json"
)

// Below the sidecar's own limits (150 s / 120 s): the helper is stopped before the caller gives up.
const (
	brokerApplyTimeout = 120 * time.Second
	brokerTestTimeout  = 90 * time.Second
	brokerMaxRevision  = 999_999_999_999
	egressMaxBytes     = 64 << 10
)

var (
	brokerAliasRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}[a-z0-9]$`)
	brokerTopKeys   = map[string]bool{"revision": true, "alias": true, "present": true, "enabled": true, "settings": true}
	brokerSettingKs = map[string]bool{
		"alias": true, "display_name": true, "issuer": true, "authorization_url": true,
		"token_url": true, "jwks_url": true, "client_id": true, "client_secret": true,
	}
	egressReasons = map[string]string{"management_plane_closed": "the management network is closed"}
)

// BrokerResult is one amastan-priv run: its output and exit code.
type BrokerResult struct {
	Stdout, Stderr []byte
	ExitCode       int
}

// PrivBrokerRunner runs bin (an absolute path, never a PATH lookup) with the verb and the staged
// file path only. A non-zero exit is a result, not an error; a timeout is context.DeadlineExceeded
// and a missing helper wraps fs.ErrNotExist.
func PrivBrokerRunner(bin string) func(ctx context.Context, verb, path string) (BrokerResult, error) {
	return func(ctx context.Context, verb, path string) (BrokerResult, error) {
		var out, errb bytes.Buffer
		cmd := exec.CommandContext(ctx, bin, verb, path) //nolint:gosec // fixed helper, allowlisted verb, staged path
		cmd.Stdout, cmd.Stderr = &out, &errb
		cmd.WaitDelay = 5 * time.Second
		err := cmd.Run()
		res := BrokerResult{Stdout: out.Bytes(), Stderr: errb.Bytes()}
		if ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return res, context.DeadlineExceeded
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			res.ExitCode = exit.ExitCode()
			return res, nil
		}
		return res, err
	}
}

type brokerShapeError string

func (e brokerShapeError) Error() string { return string(e) }

// checkBrokerRequest is the lab agent's _check_request: shape only, before anything is written.
// Messages never carry a field value (the request holds the secret).
func checkBrokerRequest(raw []byte, test bool) (map[string]any, int64, string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var probe any
	if err := dec.Decode(&probe); err != nil {
		return nil, 0, "", brokerShapeError("invalid broker request")
	}
	if dec.More() {
		return nil, 0, "", brokerShapeError("invalid broker request")
	}
	req, ok := probe.(map[string]any)
	if !ok {
		return nil, 0, "", brokerShapeError("broker request has unexpected fields")
	}
	for k := range req {
		if !brokerTopKeys[k] {
			return nil, 0, "", brokerShapeError("broker request has unexpected fields")
		}
	}
	num, ok := req["revision"].(json.Number)
	revision, err := strconv.ParseInt(string(num), 10, 64)
	if !ok || err != nil || revision < 1 || revision > brokerMaxRevision {
		return nil, 0, "", brokerShapeError("broker request revision must be a positive integer")
	}
	alias, ok := req["alias"].(string)
	if !ok || !brokerAliasRe.MatchString(alias) {
		return nil, 0, "", brokerShapeError("broker request alias is not valid")
	}
	for _, key := range []string{"present", "enabled"} {
		if _, ok := req[key].(bool); !ok {
			return nil, 0, "", brokerShapeError(fmt.Sprintf("broker request %s must be true or false", key))
		}
	}
	secret := ""
	settingsRaw, hasSettings := req["settings"]
	if req["present"].(bool) || (hasSettings && settingsRaw != nil) {
		settings, ok := settingsRaw.(map[string]any)
		if !ok {
			return nil, 0, "", brokerShapeError("broker request settings are not valid")
		}
		for k := range settings {
			if !brokerSettingKs[k] {
				return nil, 0, "", brokerShapeError("broker request settings are not valid")
			}
		}
		for _, v := range settings {
			if _, ok := v.(string); !ok {
				return nil, 0, "", brokerShapeError("broker request settings must be text")
			}
		}
		if a, ok := settings["alias"]; ok && a != alias {
			return nil, 0, "", brokerShapeError("broker request alias does not match its settings")
		}
		_, hasSecret := settings["client_secret"]
		if test && hasSecret {
			return nil, 0, "", brokerShapeError("a Test request never carries the client secret")
		}
		secret, _ = settings["client_secret"].(string)
	}
	return req, revision, secret, nil
}

// stageBrokerRequest writes req to dir/name: dir 0700 (never a link), file 0600, created
// exclusively without following a link. A file left by a crashed run for the same revision goes.
var errStagingNotRealDir = errors.New("the staging folder is not a real directory")

// stagingFailure is the log text of a staging error: what went wrong, never the path.
func stagingFailure(err error) string {
	if errors.Is(err, errStagingNotRealDir) {
		return errStagingNotRealDir.Error()
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Op + ": " + pe.Err.Error()
	}
	return "unexpected error"
}

func stageBrokerRequest(dir, name string, req map[string]any) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", errStagingNotRealDir
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return "", err
	}
	_, werr := f.Write(body)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return "", werr
	}
	return path, nil
}

func redactSecret(text, secret string) string {
	if secret == "" {
		return text
	}
	return strings.ReplaceAll(text, secret, "[redacted]")
}

// lastJSONObject is the summary keycloak-init prints: the last stdout line that is a JSON object.
func lastJSONObject(stdout string) map[string]any {
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var doc map[string]any
		dec := json.NewDecoder(strings.NewReader(line))
		dec.UseNumber()
		if dec.Decode(&doc) == nil && doc != nil {
			return doc
		}
	}
	return nil
}

func textOf(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		if !x {
			return ""
		}
		return "True"
	default:
		return fmt.Sprint(x)
	}
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func clipTail(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[len(r)-n:])
	}
	return s
}

// runBrokerVerb is the lab agent's _run: (summary, plain failure detail).
func (s *Server) runBrokerVerb(verb, path string, timeout time.Duration, secret string) (map[string]any, string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	res, err := s.cfg.BrokerRun(ctx, verb, path)
	switch {
	case err == nil:
	case errors.Is(err, context.DeadlineExceeded):
		return nil, fmt.Sprintf("the identity service step did not finish within %d s", int(timeout.Seconds()))
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, fs.ErrNotExist):
		return nil, "the privileged helper (amastan-priv) is not installed"
	default:
		s.cfg.Logf("%s did not start: %s", verb, redactSecret(err.Error(), secret))
		return nil, "the identity service step could not start"
	}
	summary := lastJSONObject(redactSecret(string(res.Stdout), secret))
	if res.ExitCode != 0 {
		s.cfg.Logf("%s exited %d: %s", verb, res.ExitCode, clipTail(redactSecret(string(res.Stderr), secret), 400))
		if summary == nil {
			return nil, fmt.Sprintf("the identity service step failed (exit %d)", res.ExitCode)
		}
	}
	if summary == nil {
		return nil, "the identity service step gave no result"
	}
	return summary, ""
}

// extendWriteDeadline lets one answer outlive Serve's 30 s write timeout (the helper may run up to
// the verb's timeout). Without it the sidecar sees a dropped answer: a failure, never a pass.
func (s *Server) extendWriteDeadline(w http.ResponseWriter, timeout time.Duration) {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout + 15*time.Second)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		s.cfg.Logf("broker answer deadline not extended: %v", err)
	}
}

func (s *Server) brokerRequest(w http.ResponseWriter, r *http.Request, test bool) (map[string]any, int64, string, bool) {
	if s.cfg.BrokerRun == nil || s.cfg.BrokerStagingDir == "" {
		writeDetail(w, http.StatusServiceUnavailable, "company sign-in unavailable")
		return nil, 0, "", false
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeDetail(w, http.StatusBadRequest, "invalid broker request")
		return nil, 0, "", false
	}
	req, revision, secret, err := checkBrokerRequest(raw, test)
	if err != nil {
		writeDetail(w, http.StatusBadRequest, clip(err.Error(), 200))
		return nil, 0, "", false
	}
	return req, revision, secret, true
}

// brokerOnLite (ruling W9-4 LITE): true only when runtime.env's stored SWG_COMPOSE_CMD is the Lite
// pack's. Anything else (no file, no argv) goes on to amastan-priv, which re-checks the argv it runs.
func (s *Server) brokerOnLite() bool {
	if s.cfg.RuntimeEnv == "" {
		return false
	}
	vars, err := stackenv.ParseDotenv(s.cfg.RuntimeEnv)
	return err == nil && stackenv.ComposeIsLite(vars["SWG_COMPOSE_CMD"])
}

func (s *Server) stageOrFail(w http.ResponseWriter, name string, req map[string]any) (string, bool) {
	path, err := stageBrokerRequest(s.cfg.BrokerStagingDir, name, req)
	if err != nil {
		s.cfg.Logf("broker request not staged: %s", stagingFailure(err))
		writeDetail(w, http.StatusInternalServerError, "cannot stage the broker request")
		return "", false
	}
	return path, true
}

// keycloakBrokerApply applies the full latest revision: {state: applied|failed, revision, detail}.
func (s *Server) keycloakBrokerApply(w http.ResponseWriter, r *http.Request) {
	req, revision, secret, ok := s.brokerRequest(w, r, false)
	if !ok {
		return
	}
	if s.brokerOnLite() {
		writeJSON(w, http.StatusOK, map[string]any{"state": "failed", "revision": revision, "detail": stackenv.KeycloakBrokerLiteDetail})
		return
	}
	path, ok := s.stageOrFail(w, fmt.Sprintf("req-%d.json", revision), req)
	if !ok {
		return
	}
	defer func() { _ = os.Remove(path) }()
	s.extendWriteDeadline(w, brokerApplyTimeout)
	summary, detail := s.runBrokerVerb("keycloak-broker-apply", path, brokerApplyTimeout, secret)
	if summary == nil {
		writeJSON(w, http.StatusOK, map[string]any{"state": "failed", "revision": revision, "detail": detail})
		return
	}
	state := "failed"
	if st, _ := summary["state"].(string); st == "applied" || st == "failed" {
		state = st
	}
	rev, has := summary["revision"]
	if !has {
		rev = revision
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":    state,
		"revision": rev,
		"detail":   clip(redactSecret(textOf(summary["detail"]), secret), 300),
	})
}

// keycloakBrokerTest runs the Test in keycloak-init: {state: tested|failed, ok, revision, detail}.
func (s *Server) keycloakBrokerTest(w http.ResponseWriter, r *http.Request) {
	req, revision, _, ok := s.brokerRequest(w, r, true)
	if !ok {
		return
	}
	if s.brokerOnLite() {
		writeJSON(w, http.StatusOK, map[string]any{"state": "failed", "ok": false, "revision": revision, "detail": stackenv.KeycloakBrokerLiteDetail})
		return
	}
	path, ok := s.stageOrFail(w, fmt.Sprintf("test-%d.json", revision), req)
	if !ok {
		return
	}
	defer func() { _ = os.Remove(path) }()
	s.extendWriteDeadline(w, brokerTestTimeout)
	summary, detail := s.runBrokerVerb("keycloak-broker-test", path, brokerTestTimeout, "")
	if summary == nil {
		writeJSON(w, http.StatusOK, map[string]any{"state": "failed", "ok": false, "revision": revision, "detail": detail})
		return
	}
	passed := summary["ok"] == true && summary["state"] == "tested"
	state := "failed"
	if passed {
		state = "tested"
	}
	rev, has := summary["revision"]
	if !has {
		rev = revision
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":    state,
		"ok":       passed,
		"revision": rev,
		"detail":   clip(textOf(summary["detail"]), 300),
	})
}

// mgmtEgress answers {ready: true|false|null, state, reason}; null when the file is missing or
// unreadable. ready is false only when W9-1e's file says not_ready.
func (s *Server) mgmtEgress(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, readMgmtEgressState(s.cfg.MgmtEgressState))
}

func readMgmtEgressState(path string) map[string]any {
	if path == "" {
		return MgmtEgressFromRead(nil, fs.ErrNotExist)
	}
	f, err := os.Open(path)
	if err != nil {
		return MgmtEgressFromRead(nil, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, egressMaxBytes))
	return MgmtEgressFromRead(raw, err)
}

// MgmtEgressFromRead is the route's answer for one read of the state file (its bytes and the read's
// error). `amastan status` judges the file with it (W9 rule 7 notices), so the CLI says what the sidecar
// hears from GET /v1/net/mgmt-egress.
func MgmtEgressFromRead(raw []byte, err error) map[string]any {
	unknown := func(reason string) map[string]any {
		return map[string]any{"ready": nil, "state": "unknown", "reason": reason}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return unknown("the management egress state is not written")
	}
	if len(raw) > egressMaxBytes {
		raw = raw[:egressMaxBytes] // as the route's LimitReader
	}
	var doc map[string]any
	if err != nil || json.Unmarshal(raw, &doc) != nil || doc == nil {
		return unknown("the management egress state cannot be read")
	}
	switch state, _ := doc["state"].(string); state {
	case "ready", "degraded":
		return map[string]any{"ready": true, "state": state, "reason": ""}
	case "not_ready":
		reason := textOf(doc["reason"])
		if reason == "" {
			reason = "no reason given"
		}
		reason = clip(reason, 200)
		if plain, ok := egressReasons[reason]; ok {
			reason = plain
		}
		return map[string]any{"ready": false, "state": state, "reason": reason}
	}
	return unknown("the management egress state cannot be read")
}
