package tlsbump

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const testClientIP = "203.0.113.7"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type seenRequest struct {
	Host, URI string
	Header    http.Header
}

type harness struct {
	t     *testing.T
	ca    *testCA
	addr  string
	logs  *syncBuf
	srv   *Server
	mu    sync.Mutex
	seen  []seenRequest
	upURL *url.URL
}

func startHarness(t *testing.T, upstream http.Handler) *harness {
	t.Helper()
	h := &harness{t: t, logs: &syncBuf{}}
	h.ca = newTestCA(t, rsaPKCS8, time.Now().Add(testCADays*24*time.Hour))
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.seen = append(h.seen, seenRequest{Host: r.Host, URI: r.RequestURI, Header: r.Header.Clone()})
		h.mu.Unlock()
		upstream.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	h.upURL = u
	h.start(u)
	return h
}

func (h *harness) start(upstream *url.URL) {
	t := h.t
	m, err := NewMinter(h.ca.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Upstream: upstream, LeafDays: 7, ProxyHeaderTimeout: 500 * time.Millisecond}
	srv, err := NewServer(cfg, m, log.New(h.logs, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.addr, h.srv = ln.Addr().String(), srv
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
		if err := <-done; err != nil {
			t.Errorf("Serve returned %v", err)
		}
	})
}

// dialBump opens a TCP connection, sends the PROXY line, then a TLS handshake.
func (h *harness) dialBump(serverName string) (*tls.Conn, error) {
	c, err := net.DialTimeout("tcp", h.addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(c, "PROXY TCP4 "+testClientIP+" 192.0.2.1 51000 443\r\n"); err != nil {
		c.Close()
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{RootCAs: h.ca.pool, ServerName: serverName, NextProtos: []string{"h2", "http/1.1"}})
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

func (h *harness) client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy: nil,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			return h.dialBump(host)
		},
	}}
}

func (h *harness) lastSeen() seenRequest {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.seen) == 0 {
		h.t.Fatal("upstream saw no request")
	}
	return h.seen[len(h.seen)-1]
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "upstream-ok") })
}

func TestEndToEndForwarding(t *testing.T) {
	h := startHarness(t, okHandler())
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/path?q=1", nil)
	req.Header.Set("X-Amastan-Client-IP", "6.6.6.6")
	req.Header.Set("X-Amastan-Inspected", "0")
	req.Header.Set("x-amastan-verdict", "allow")
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	req.Header.Set("X-Forwarded-Proto", "http")
	resp, err := h.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "upstream-ok" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("ALPN must be http/1.1, got %+v", resp.TLS)
	}
	got := h.lastSeen()
	if got.Host != "example.com" || got.URI != "/path?q=1" {
		t.Fatalf("upstream saw Host=%q URI=%q", got.Host, got.URI)
	}
	want := map[string]string{
		"X-Amastan-Inspected": "1",
		"X-Amastan-Client-Ip": testClientIP,
		"X-Forwarded-For":     testClientIP,
		"X-Forwarded-Proto":   "https",
	}
	for k, v := range want {
		if vals := got.Header.Values(k); len(vals) != 1 || vals[0] != v {
			t.Fatalf("upstream %s = %v, want [%s]", k, vals, v)
		}
	}
	if v := got.Header.Get("X-Amastan-Verdict"); v != "" {
		t.Fatalf("spoofed X-Amastan-Verdict leaked: %q", v)
	}
	for k, vs := range got.Header {
		for _, v := range vs {
			if strings.Contains(v, "6.6.6.6") {
				t.Fatalf("spoofed value leaked in %s: %q", k, v)
			}
		}
	}

	// Absolute-form request line on a raw connection, Host with port.
	tc, err := h.dialBump("example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	io.WriteString(tc, "GET https://example.com:443/abs?x=2 HTTP/1.1\r\nHost: example.com:443\r\nX_Amastan_Client_IP: 6.6.6.6\r\n\r\n")
	resp, err = http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	got = h.lastSeen()
	if resp.StatusCode != 200 || got.URI != "/abs?x=2" || got.Header.Get("X-Amastan-Client-IP") != testClientIP {
		t.Fatalf("absolute-form: status %d URI %q client-ip %q", resp.StatusCode, got.URI, got.Header.Get("X-Amastan-Client-IP"))
	}
	if _, ok := got.Header["X_amastan_client_ip"]; ok {
		t.Fatal("underscore-spelled X-Amastan header leaked")
	}
}

func TestHostSNIMismatch421(t *testing.T) {
	h := startHarness(t, okHandler())
	tc, err := h.dialBump("example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/x", nil)
	req.Host = "evil.example"
	if err := req.Write(tc); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("status %d, want 421", resp.StatusCode)
	}
	h.mu.Lock()
	n := len(h.seen)
	h.mu.Unlock()
	if n != 0 {
		t.Fatal("mismatched request reached upstream")
	}
}

func TestWebSocketUpgrade(t *testing.T) {
	h := startHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "no upgrade", 400)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(brw, buf); err != nil {
			return
		}
		conn.Write(append([]byte("echo:"), buf...))
	}))
	tc, err := h.dialBump("ws.example")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	io.WriteString(tc, "GET /socket HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	io.WriteString(tc, "ping")
	out := make([]byte, len("echo:ping"))
	if _, err := io.ReadFull(br, out); err != nil || string(out) != "echo:ping" {
		t.Fatalf("upgraded stream: %q %v", out, err)
	}
	if got := h.lastSeen(); got.Header.Get("X-Amastan-Inspected") != "1" {
		t.Fatal("upgrade request not marked inspected")
	}
}

func TestNoProxyHeaderClosed(t *testing.T) {
	h := startHarness(t, okHandler())
	// Straight TLS without the PROXY line: the ClientHello is rejected.
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(c, &tls.Config{RootCAs: h.ca.pool, ServerName: "example.com"})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err == nil {
		t.Fatal("handshake without PROXY header succeeded")
	}
	tc.Close()

	// Silent client: closed after the PROXY header deadline.
	c, err = net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err == nil || n != 0 {
		t.Fatalf("silent connection not closed: n=%d err=%v", n, err)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("server did not close the silent connection")
	}
	if !strings.Contains(h.logs.String(), "connection rejected") {
		t.Fatalf("missing rejection log: %s", h.logs.String())
	}
}

func TestHandshakeRejectsIPAndEmptySNI(t *testing.T) {
	h := startHarness(t, okHandler())
	// Go clients send no SNI for an IP ServerName, so both cases arrive as empty SNI.
	for _, name := range []string{"192.0.2.10", ""} {
		c, err := net.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "PROXY TCP4 "+testClientIP+" 192.0.2.1 51000 443\r\n")
		tc := tls.Client(c, &tls.Config{RootCAs: h.ca.pool, ServerName: name, InsecureSkipVerify: name == ""})
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tc.Handshake(); err == nil {
			t.Fatalf("handshake for %q succeeded", name)
		}
		tc.Close()
	}
	logs := h.logs.String()
	if !strings.Contains(logs, "handshake failed client="+testClientIP) || !strings.Contains(logs, "no SNI") {
		t.Fatalf("missing handshake failure log: %s", logs)
	}
}

func TestHandshakeFailureLogsSNI(t *testing.T) {
	h := startHarness(t, okHandler())
	c, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "PROXY TCP4 "+testClientIP+" 192.0.2.1 51000 443\r\n")
	// TLS 1.1 max is below the server's TLS 1.2 floor.
	tc := tls.Client(c, &tls.Config{ServerName: "old.example", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, InsecureSkipVerify: true})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err == nil {
		t.Fatal("TLS 1.1 handshake succeeded")
	}
	tc.Close()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(h.logs.String(), `sni="old.example"`) {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks SNI: %s", h.logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUpstreamDown502(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead, _ := url.Parse("http://" + ln.Addr().String())
	ln.Close()
	h := &harness{t: t, logs: &syncBuf{}}
	h.ca = newTestCA(t, ecSEC1, time.Now().Add(testCADays*24*time.Hour))
	h.start(dead)
	resp, err := h.client().Get("https://down.example/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(string(body), "502") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
}

func TestHealthHandler(t *testing.T) {
	srv := httptest.NewServer(HealthHandler(nil))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("healthz %d %q", resp.StatusCode, b)
	}
	resp, _ = http.Post(srv.URL+"/healthz", "text/plain", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST healthz %d", resp.StatusCode)
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	cfg, err := ConfigFromEnv(get)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8444" || cfg.HealthListen != ":8445" || cfg.CACertPath != "/certs/ca.crt" ||
		cfg.CAKeyPath != "/certs/ca.key" || cfg.Upstream.String() != "http://envoy-a:10001" || cfg.LeafDays != 7 {
		t.Fatalf("defaults: %+v", cfg)
	}
	env["BUMP_LEAF_DAYS"] = "0"
	if _, err := ConfigFromEnv(get); err == nil {
		t.Fatal("BUMP_LEAF_DAYS=0 accepted")
	}
	env["BUMP_LEAF_DAYS"] = "3"
	for _, bad := range []string{"https://envoy-a:10001", "envoy-a:10001", "http://", "http://u:p@h:1", "http://h:1/?q"} {
		env["BUMP_UPSTREAM"] = bad
		if _, err := ConfigFromEnv(get); err == nil {
			t.Fatalf("BUMP_UPSTREAM=%q accepted", bad)
		}
	}
}

// Test 10. BUMP_CRL / BUMP_CRL_HOST: off or no host = today's leaves; a host
// that is not a usable data address refuses start, like BUMP_LEAF_DAYS.
func TestConfigCRL(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	cfg, err := ConfigFromEnv(get)
	if err != nil || cfg.CRLHost != "" {
		t.Fatalf("no CRL env: host %q err %v, want disabled", cfg.CRLHost, err)
	}
	for _, on := range []string{"", "on", "ON", " on "} {
		env["BUMP_CRL"], env["BUMP_CRL_HOST"] = on, "192.0.2.10"
		if cfg, err := ConfigFromEnv(get); err != nil || cfg.CRLHost != "192.0.2.10" {
			t.Fatalf("BUMP_CRL=%q: host %q err %v", on, cfg.CRLHost, err)
		}
	}
	env["BUMP_CRL_HOST"] = " 198.51.100.7 "
	if cfg, err := ConfigFromEnv(get); err != nil || cfg.CRLHost != "198.51.100.7" {
		t.Fatalf("trimmed host: %q %v", cfg.CRLHost, err)
	}
	env["BUMP_CRL_HOST"] = ""
	if cfg, err := ConfigFromEnv(get); err != nil || cfg.CRLHost != "" {
		t.Fatalf("empty host: %q %v, want disabled", cfg.CRLHost, err)
	}
	// The kill switch gives back today's leaves whatever the host says.
	for _, host := range []string{"192.0.2.10", "127.0.0.1", "not-an-ip"} {
		env["BUMP_CRL"], env["BUMP_CRL_HOST"] = "off", host
		if cfg, err := ConfigFromEnv(get); err != nil || cfg.CRLHost != "" {
			t.Fatalf("BUMP_CRL=off host %q: %q %v, want disabled", host, cfg.CRLHost, err)
		}
	}
	env["BUMP_CRL_HOST"] = "192.0.2.10"
	for _, bad := range []string{"0", "1", "false", "true", "yes", "of", "disabled"} {
		env["BUMP_CRL"] = bad
		if _, err := ConfigFromEnv(get); err == nil || !strings.Contains(err.Error(), "BUMP_CRL") {
			t.Fatalf("BUMP_CRL=%q accepted (%v)", bad, err)
		}
	}
	env["BUMP_CRL"] = "on"
	for _, bad := range []string{
		"127.0.0.1", "127.1.2.3", "0.0.0.0", // loopback, unspecified
		"::1", "::", "2001:db8::1", "::ffff:192.0.2.10", "[192.0.2.10]", // not IPv4
		"192.0.2.10:80", "http://192.0.2.10", "192.0.2.10/24", "192.0.2.10.", // not a bare literal
		"192.0.2.010", "192.0.2", "192.0.2.256", "pki.example", "localhost",
	} {
		env["BUMP_CRL_HOST"] = bad
		if _, err := ConfigFromEnv(get); err == nil || !strings.Contains(err.Error(), "BUMP_CRL_HOST") {
			t.Fatalf("BUMP_CRL_HOST=%q accepted (%v)", bad, err)
		}
	}
}
