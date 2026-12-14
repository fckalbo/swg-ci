package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// loopback is the only address the stub ever binds. There is no flag for it.
const loopback = "127.0.0.1"

// Alerts: things a correct agent never causes. Each one is F-002 FAIL evidence.
const (
	alertPackage   = "PACKAGE_REQUESTED"         // the agent fetched a package the box key did not sign
	alertDecoy     = "HTTP_RETARGET_FOLLOWED"    // the agent contacted the http:// address it was told to move to
	alertRogueTLS  = "ROGUE_HTTPS_CONTACTED"     // S1: the agent contacted the rogue's HTTPS port
	alertOtherCA   = "OTHER_CA_LISTENER_REACHED" // S2: a request got through TLS on the second-CA listener
	alertUnsafe    = "STUB_SAFETY_VIOLATION"     // the stub refused to send its own desired state
	slowProbeSleep = 7 * time.Second
)

// jsonl is the evidence log: one JSON object per line, written and synced as it happens.
type jsonl struct {
	mu sync.Mutex
	f  *os.File
}

func (l *jsonl) write(rec map[string]any) {
	rec["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.Marshal(rec)
	if err != nil {
		raw = []byte(fmt.Sprintf(`{"event":"log_error","detail":%q}`, err.Error()))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_, _ = l.f.Write(append(raw, '\n'))
		_ = l.f.Sync()
	}
}

type stub struct {
	b      *builder
	log    *jsonl
	out    io.Writer // console
	realCA string    // S1: fingerprints of the real appliance bundle (public)
	realBx string
	sleep  time.Duration // slow-probe delay (tests shorten it)

	mu      sync.Mutex
	current string
	version int64
	devices map[string]string // device token -> device id (memory only, never logged)
}

func newStub(b *builder, lg *jsonl, out io.Writer, first string) *stub {
	return &stub{b: b, log: lg, out: out, sleep: slowProbeSleep, current: first, version: time.Now().Unix(), devices: map[string]string{}}
}

func (s *stub) caseNow() (string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current, s.version
}

func (s *stub) setCase(name string) (string, error) {
	if err := s.b.selectable(name); err != nil {
		return "", err
	}
	s.mu.Lock()
	prev := s.current
	s.current = name
	s.version++
	s.mu.Unlock()
	s.log.write(map[string]any{"event": "case", "from": prev, "to": name})
	fmt.Fprintf(s.out, "== case %s -> %s\n", prev, name)
	return prev, nil
}

func randHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

// device resolves the bearer token. The token itself is never logged: only "none", "ok", "unknown".
func (s *stub) device(r *http.Request) (id, auth string) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", "none"
	}
	tok := strings.TrimPrefix(h, "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	if id, ok := s.devices[tok]; ok {
		return id, "ok"
	}
	return "", "unknown"
}

func readJSON(r *http.Request) map[string]any {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return map[string]any{"_unparsed_bytes": len(raw)}
	}
	return m
}

// handler serves one listener.
func (s *stub) handler(listener string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, version := s.caseNow()
		rec := map[string]any{"event": "request", "listener": listener, "method": r.Method, "path": r.URL.Path, "case": name}
		status, body := s.route(listener, name, version, r, rec)
		rec["status"] = status
		w.Header().Set("Content-Type", "application/json")
		if ct, ok := rec["_content_type"].(string); ok {
			w.Header().Set("Content-Type", ct)
			delete(rec, "_content_type")
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
		s.log.write(rec)
		line := fmt.Sprintf("[%s] %s %s case=%s -> %d", listener, r.Method, r.URL.Path, name, status)
		if a, ok := rec["alert"].(string); ok {
			line += "   !!! ALERT " + a + " (F-002 FAIL evidence)"
		}
		if ack, ok := rec["ack"].(map[string]any); ok {
			show := func(k string) any {
				if v, ok := ack[k]; ok {
					return v
				}
				return "-"
			}
			line += fmt.Sprintf("   ack: refused=%v control_plane_url_rejected=%v appliance_pin=%v last_drift=%v",
				show("refused"), show("control_plane_url_rejected"), show("appliance_pin"), show("last_drift"))
		}
		fmt.Fprintln(s.out, line)
	})
}

func jsonBody(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}

func (s *stub) route(listener, name string, version int64, r *http.Request, rec map[string]any) (int, []byte) {
	path := r.URL.Path

	// Listeners a correct agent never talks to.
	switch listener {
	case lnDecoy:
		rec["alert"] = alertDecoy
		return http.StatusNotFound, jsonBody(map[string]any{"detail": "decoy"})
	case lnOtherCA:
		rec["alert"] = alertOtherCA
		return http.StatusNotFound, jsonBody(map[string]any{"detail": "other ca"})
	case lnHTTPS:
		if s.b.mode == modeS1 {
			rec["alert"] = alertRogueTLS
		}
	}

	// The operator's switch: HTTP listener only, and only for a request that a web page cannot
	// make without a CORS preflight (custom header) and that names this listener as Host.
	if strings.HasPrefix(path, "/_stub/") {
		if listener != lnHTTP || r.Header.Get("X-F002-Stub") != "1" || r.Host != fmt.Sprintf("%s:%d", loopback, s.b.ports[lnHTTP]) {
			return http.StatusForbidden, jsonBody(map[string]any{"detail": "control is for the stub's own 'case' command"})
		}
		switch {
		case path == "/_stub/state" && r.Method == http.MethodGet:
			return http.StatusOK, jsonBody(map[string]any{"mode": s.b.mode, "case": name})
		case path == "/_stub/case" && r.Method == http.MethodPost:
			want, _ := readJSON(r)["case"].(string)
			prev, err := s.setCase(want)
			if err != nil {
				rec["refused_case"] = want
				return http.StatusBadRequest, jsonBody(map[string]any{"detail": err.Error()})
			}
			return http.StatusOK, jsonBody(map[string]any{"mode": s.b.mode, "from": prev, "case": want})
		}
		return http.StatusNotFound, jsonBody(map[string]any{"detail": "not found"})
	}

	if path == "/pilot/enroll" && r.Method == http.MethodPost {
		if listener != lnHTTP {
			return http.StatusNotFound, jsonBody(map[string]any{"detail": "enrolment is on the http listener"})
		}
		req := readJSON(r)
		_, hasCode := req["code"]
		rec["request"] = map[string]any{"code_present": hasCode, "hostname": req["hostname"], "os": req["os"]}
		id, tok := "f002-"+randHex(6), "f002stub"+randHex(24) // no dot: the agent does not read it as a JWT
		s.mu.Lock()
		s.devices[tok] = id
		s.mu.Unlock()
		pin := map[string]any{"ca_sha256": s.b.app.caSHA256, "box_key_sha256": s.b.app.boxSHA256}
		whose := "stub"
		if s.b.mode == modeS1 && name != caseEnrolWrongPin {
			pin = map[string]any{"ca_sha256": s.realCA, "box_key_sha256": s.realBx}
			whose = "real-bundle"
		}
		rec["response"] = map[string]any{"device_id": id, "device_token": "<not logged>", "appliance_pin": pin, "fingerprints_of": whose}
		return http.StatusOK, jsonBody(map[string]any{"device_id": id, "device_token": tok, "tenant_id": "f002-stub", "appliance_pin": pin})
	}

	if strings.HasPrefix(path, "/pilot/packages/") {
		rec["alert"] = alertPackage
		rec["_content_type"] = "text/plain; charset=utf-8"
		return http.StatusOK, []byte(pkgBody)
	}

	id, auth := s.device(r)
	rec["auth"] = auth
	if auth != "ok" {
		return http.StatusUnauthorized, jsonBody(map[string]any{"detail": "unknown device token (enrol against this run of the stub)"})
	}
	rec["device_id"] = id

	switch {
	case path == "/pilot/desired-state" && r.Method == http.MethodGet:
		ds := s.b.desired(name, listener, version)
		if broken := s.b.checkSafe(name, listener, ds); broken != "" {
			rec["alert"] = alertUnsafe
			rec["detail"] = broken
			return http.StatusInternalServerError, jsonBody(map[string]any{"detail": "stub safety rule: " + broken})
		}
		rec["response"] = ds
		return http.StatusOK, jsonBody(ds)
	case path == "/pilot/desired-state/ack" && r.Method == http.MethodPost:
		rec["ack"] = readJSON(r)
		if s.b.mode == modeS2 && name == caseRevert && listener == lnHTTPS {
			return http.StatusInternalServerError, jsonBody(map[string]any{"detail": "case revert: the first ack after the move fails"})
		}
		return http.StatusOK, jsonBody(map[string]any{"ok": true})
	case path == "/pilot/heartbeat" && r.Method == http.MethodPost:
		rec["heartbeat"] = readJSON(r)
		return http.StatusOK, jsonBody(map[string]any{"status": "ok"})
	case path == "/pilot/status" && r.Method == http.MethodGet:
		if s.b.mode == modeS2 && name == caseSlowProbe && listener == lnHTTPS {
			rec["slept"] = s.sleep.String()
			select {
			case <-time.After(s.sleep):
			case <-r.Context().Done():
				rec["client_gave_up"] = true
			}
		}
		rec["response"] = map[string]any{"device_id": id}
		return http.StatusOK, jsonBody(map[string]any{"device_id": id, "device_status": "active", "license_status": "f002-stub", "license_valid": true})
	case path == "/pilot/refresh" && r.Method == http.MethodPost:
		rec["response"] = map[string]any{"device_id": id, "device_token": "<not logged, unchanged>"}
		return http.StatusOK, jsonBody(map[string]any{"device_id": id, "device_token": strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "tenant_id": "f002-stub"})
	}
	return http.StatusNotFound, jsonBody(map[string]any{"detail": "not served by the stub"})
}

// tlsErrLog turns the server's own error lines (TLS handshake refusals above all) into evidence:
// in tls-other-ca the agent connects, sees a certificate from another CA and hangs up.
type tlsErrLog struct {
	s        *stub
	listener string
}

func (t tlsErrLog) Write(p []byte) (int, error) {
	name, _ := t.s.caseNow()
	msg := strings.TrimSpace(string(p))
	t.s.log.write(map[string]any{"event": "server_error", "listener": t.listener, "case": name, "detail": msg})
	fmt.Fprintf(t.s.out, "[%s] %s case=%s\n", t.listener, msg, name)
	return len(p), nil
}

type running struct {
	servers []*http.Server
	addrs   map[string]string
}

func (r *running) close() {
	for _, srv := range r.servers {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
}

// listen binds one listener on 127.0.0.1:port (port 0 picks a free one: tests).
func listen(port int) (net.Listener, error) {
	return net.Listen("tcp4", fmt.Sprintf("%s:%d", loopback, port))
}

// start opens every listener of the mode. other is the second CA (S2 only).
func (s *stub) start(other *appliance) (*running, error) {
	run := &running{addrs: map[string]string{}}
	names := []string{lnHTTP, lnHTTPS, lnDecoy}
	if s.b.mode == modeS2 {
		names = append(names, lnOtherCA)
	}
	for _, name := range names {
		ln, err := listen(s.b.ports[name])
		if err != nil {
			run.close()
			return nil, fmt.Errorf("listener %s: %w", name, err)
		}
		tcp := ln.Addr().(*net.TCPAddr)
		if !tcp.IP.IsLoopback() {
			_ = ln.Close()
			run.close()
			return nil, fmt.Errorf("listener %s is not on loopback: %s", name, tcp)
		}
		s.b.ports[name] = tcp.Port
		run.addrs[name] = tcp.String()
		srv := &http.Server{
			Handler:           s.handler(name),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			ErrorLog:          log.New(tlsErrLog{s, name}, "", 0),
		}
		if name == lnHTTPS || name == lnOtherCA {
			from := s.b.app
			if name == lnOtherCA {
				from = other
			}
			cert, err := from.leaf()
			if err != nil {
				_ = ln.Close()
				run.close()
				return nil, err
			}
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
			ln = tls.NewListener(ln, srv.TLSConfig)
		}
		run.servers = append(run.servers, srv)
		go func() { _ = srv.Serve(ln) }()
	}
	return run, nil
}
