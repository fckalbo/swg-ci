package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

// F-002, second part: the proxy, DNS, firewall, browser-policy and DLP sections of desired state
// (and the one-shot RBI launch) carry no signature. These tests run the reconciler as the
// service wires it (app.New: real store, real control-plane client, real migration) against a
// fake appliance, once on plain http:// (the :8010 role) and once on https:// with a certificate
// from the pinned CA (the :8443 role). Only the OS enforcers are replaced by recorders.

// fakeAppliance answers the pilot API the reconciler uses and keeps what the agent reported.
type fakeAppliance struct {
	srv *httptest.Server

	mu      sync.Mutex
	state   domain.DesiredState
	fetches int
	probes  int
	acks    []domain.TelemetrySummary
	ackFail bool // answer the ack with 500 (first-tick revert)

	certMu sync.Mutex
	cert   *tls.Certificate // the TLS leaf presented now (useCert switches it, as a reload does)
}

// useCert makes the HTTPS listener present c from the next handshake on, at the same address,
// and drops open connections, as the appliance does when it reloads :8443.
func (f *fakeAppliance) useCert(c tls.Certificate) {
	f.certMu.Lock()
	f.cert = &c
	f.certMu.Unlock()
	f.srv.CloseClientConnections()
}

// newFakeAppliance serves plain HTTP when cert is nil, HTTPS with that certificate otherwise.
func newFakeAppliance(t *testing.T, cert *tls.Certificate) *fakeAppliance {
	t.Helper()
	f := &fakeAppliance{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/pilot/desired-state":
			f.fetches++
			_ = json.NewEncoder(w).Encode(f.state)
		case "/pilot/desired-state/ack":
			var ack domain.TelemetrySummary
			_ = json.NewDecoder(r.Body).Decode(&ack)
			f.acks = append(f.acks, ack)
			if f.ackFail {
				http.Error(w, "ack refused", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/pilot/heartbeat":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/pilot/status":
			f.probes++
			_ = json.NewEncoder(w).Encode(map[string]string{"device_id": "dev-1"})
		default:
			http.NotFound(w, r)
		}
	})
	if cert == nil {
		f.srv = httptest.NewServer(h)
	} else {
		f.cert = cert
		f.srv = httptest.NewUnstartedServer(h)
		// GetConfigForClient, not GetCertificate: a client dialling an IP address sends no SNI,
		// and then Go serves Certificates[0] (httptest's own) instead of asking GetCertificate.
		f.srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			f.certMu.Lock()
			defer f.certMu.Unlock()
			return &tls.Config{Certificates: []tls.Certificate{*f.cert}}, nil
		}}
		f.srv.StartTLS()
	}
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAppliance) serve(ds domain.DesiredState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = ds
}

func (f *fakeAppliance) counts() (fetches, probes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches, f.probes
}

func (f *fakeAppliance) lastAck(t *testing.T) domain.TelemetrySummary {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.acks) == 0 {
		t.Fatal("the appliance received no ack")
	}
	return f.acks[len(f.acks)-1]
}

// Recorders standing in for the OS enforcers: what the PC has, and every Apply it was asked for.
type recNet struct {
	mode    string
	applied []domain.NetworkPolicy
}

func (r *recNet) Observe(context.Context) (string, string, error) { return r.mode, "", nil }
func (r *recNet) Apply(_ context.Context, n domain.NetworkPolicy) error {
	r.applied = append(r.applied, n)
	r.mode = n.ProxyMode
	return nil
}

type recDNS struct {
	mode    string
	applied []domain.DNSPolicy
}

func (r *recDNS) Observe(context.Context) (string, error) { return r.mode, nil }
func (r *recDNS) Apply(_ context.Context, d domain.DNSPolicy) error {
	r.applied = append(r.applied, d)
	r.mode = d.Mode
	return nil
}

type recFirewall struct {
	fingerprint string
	applied     []domain.DesiredState
}

func (r *recFirewall) Observe(context.Context) (string, error) { return r.fingerprint, nil }
func (r *recFirewall) Apply(_ context.Context, d domain.DesiredState) error {
	r.applied = append(r.applied, d)
	r.fingerprint = domain.FirewallFingerprint(d)
	return nil
}

type recBrowser struct {
	ok      bool
	applied []domain.BrowserPolicy
}

func (r *recBrowser) Observe(context.Context) (bool, error) { return r.ok, nil }
func (r *recBrowser) Apply(_ context.Context, b domain.BrowserPolicy) error {
	r.applied = append(r.applied, b)
	r.ok = true
	return nil
}

type recDLP struct {
	depth   int
	flushed int
	started []domain.DLPPolicy
}

func (r *recDLP) SpoolDepth(context.Context) (int, error)    { return r.depth, nil }
func (r *recDLP) Flush(context.Context, string) (int, error) { r.flushed++; return r.depth, nil }
func (r *recDLP) StartSensors(_ context.Context, p domain.DLPPolicy) error {
	r.started = append(r.started, p)
	return nil
}
func (r *recDLP) StopSensors(context.Context) error { return nil }

// agentRig is an enrolled agent built by app.New, with the OS enforcers replaced by recorders.
type agentRig struct {
	app     *App
	net     *recNet
	dns     *recDNS
	fw      *recFirewall
	browser *recBrowser
	dlp     *recDLP
	caPath  string
}

// enrolState writes what `enroll` leaves: identity, the CA file path install-ca recorded, and
// (when bundle is not nil) the appliance pin. caPEM is the content of that CA file.
func enrolState(t *testing.T, server string, bundle *pintest.Bundle, caPEM []byte) string {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("HOME", t.TempDir()) // never the developer's trust store
	t.Setenv("PILOT_CA_CERT", "")
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "")
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	store := identity.NewStore()
	if err := store.Save(context.Background(), ports.Identity{
		DeviceID: "dev-1", DeviceToken: "tok", Server: server, CACertPath: caPath,
	}); err != nil {
		t.Fatal(err)
	}
	if bundle != nil {
		if err := store.SavePin(context.Background(), bundle.Pin); err != nil {
			t.Fatal(err)
		}
	}
	return caPath
}

// startAgent is app.New on the current state directory, as the service does at start.
func startAgent(t *testing.T) (*agentRig, error) {
	t.Helper()
	t.Cleanup(func() { transport.AppliancePinned, transport.PinnedCA, transport.NextCA = nil, nil, nil })
	a, err := New(config.Load()) // as cmd/swg-agent does: PILOT_CA_CERT is read here
	if err != nil {
		return nil, err
	}
	g := &agentRig{app: a, net: &recNet{mode: "none"}, dns: &recDNS{mode: "none"}, fw: &recFirewall{}, browser: &recBrowser{}, dlp: &recDLP{}}
	a.Reconciler.Network = g.net
	a.Reconciler.DNS = g.dns
	a.Reconciler.Firewall = g.fw
	a.Reconciler.Browser = g.browser
	a.Reconciler.DLP = g.dlp
	if te, ok := a.Reconciler.Trust.(*trust.Enforcer); ok {
		te.Install = func(string, bool) error { return nil } // never the OS trust store
	}
	return g, nil
}

func enrolledAgent(t *testing.T, server string, bundle *pintest.Bundle, caPEM []byte) *agentRig {
	t.Helper()
	caPath := enrolState(t, server, bundle, caPEM)
	g, err := startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	g.caPath = caPath
	return g
}

func (g *agentRig) tick(t *testing.T) {
	t.Helper()
	if err := g.app.Reconciler.Once(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
}

// applied lists the unsigned sections the PC was changed by.
func (g *agentRig) applied() []string {
	var out []string
	if len(g.net.applied) > 0 {
		out = append(out, "proxy")
	}
	if len(g.dns.applied) > 0 {
		out = append(out, "dns")
	}
	if len(g.fw.applied) > 0 {
		out = append(out, "firewall")
	}
	if len(g.browser.applied) > 0 {
		out = append(out, "browser")
	}
	if len(g.dlp.started) > 0 {
		out = append(out, "dlp")
	}
	return out
}

// pipeProxy is what the service broadcasts to the tray on the named pipe (proxy.apply.user).
func (g *agentRig) pipeProxy() string {
	return proxyApplyFromDesired(g.app.Reconciler.LastDesired()).DirectGateway
}

// sectionsFor is a desired state carrying every unsigned section, pointing the PC at gateway.
func sectionsFor(gateway string) domain.DesiredState {
	return domain.DesiredState{
		Version:  7,
		Network:  domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: gateway, HTTPPort: 80, HTTPSPort: 443, LockUserChanges: true},
		DNS:      domain.DNSPolicy{Mode: "nrpt", ForceApplianceResolver: true, ResolverHost: gateway},
		Firewall: domain.FirewallPolicy{Enabled: true, ApprovedDNS: []string{gateway}},
		Browser:  domain.BrowserPolicy{Chrome: map[string]any{"ProxyServer": gateway + ":80"}},
		DLP:      domain.DLPPolicy{Visibility: true, Enforce: true},
	}
}

func hasAll(got []string, want ...string) bool {
	set := map[string]bool{}
	for _, s := range got {
		set[s] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

const (
	rogueGateway = "203.0.113.66"
	realGateway  = "198.51.100.79"
)

// Whoever answers in place of the appliance on plain HTTP cannot set the PC's proxy, DNS,
// firewall, browser policy or DLP policy, and cannot make it open a page: nothing is applied,
// the tray gets no gateway on the pipe, and each refused section is named in the ack.
func TestPlainHTTPAnswerSetsNothingOnThePC(t *testing.T) {
	b := pintest.New(t, "")
	rogue := newFakeAppliance(t, nil)
	forged := sectionsFor(rogueGateway)
	forged.RBILaunch = &domain.RBILaunch{ID: "x1", URL: "https://" + rogueGateway + "/login"}
	rogue.serve(forged)
	g := enrolledAgent(t, rogue.srv.URL, &b, b.CAPEM)

	g.tick(t)

	if got := g.applied(); len(got) != 0 {
		t.Fatalf("a plain HTTP answer changed the PC: %v (proxy=%+v)", got, g.net.applied)
	}
	if gw := g.pipeProxy(); gw != "" {
		t.Fatalf("the tray was sent the gateway %q from a plain HTTP answer", gw)
	}
	if rs, _ := state.LoadRuntimeStatus(); rs.GatewayHost != "" || rs.ProxyMode != "" {
		t.Fatalf("runtime status records the plain HTTP proxy: %+v", rs)
	}
	ack := rogue.lastAck(t)
	want := []string{
		"network:unauthenticated", "dns:unauthenticated", "firewall:unauthenticated",
		"browser:unauthenticated", "dlp:unauthenticated", "rbi_launch:unauthenticated",
	}
	if !hasAll(ack.Refused, want...) {
		t.Fatalf("ack refused=%v, want %v", ack.Refused, want)
	}
	journal, _ := os.ReadFile(filepath.Join(state.Dir(), "action-journal.jsonl"))
	if !strings.Contains(string(journal), "network:unauthenticated") {
		t.Fatalf("the action journal on the PC does not record the refusal:\n%s", journal)
	}
}

// A PC that already has its proxy, DNS rule, firewall lock and browser policy keeps them when a
// plain HTTP answer says "none" or says nothing (the :8010 bootstrap view carries no section).
func TestPlainHTTPAnswerLeavesWhatThePCHas(t *testing.T) {
	for name, answer := range map[string]domain.DesiredState{
		"sections say none": {
			Version:  7,
			Network:  domain.NetworkPolicy{ProxyMode: "none"},
			DNS:      domain.DNSPolicy{Mode: "none"},
			Firewall: domain.FirewallPolicy{Enabled: false},
		},
		"no section at all": {Version: 7},
	} {
		t.Run(name, func(t *testing.T) {
			b := pintest.New(t, "")
			onHTTP := newFakeAppliance(t, nil)
			onHTTP.serve(answer)
			g := enrolledAgent(t, onHTTP.srv.URL, &b, b.CAPEM)
			g.net.mode, g.dns.mode, g.fw.fingerprint, g.browser.ok = "direct", "nrpt", "lock-in-place", true

			g.tick(t)

			if got := g.applied(); len(got) != 0 {
				t.Fatalf("a plain HTTP answer changed a configured PC: %v (dns=%+v firewall calls=%d)", got, g.dns.applied, len(g.fw.applied))
			}
			if g.net.mode != "direct" || g.dns.mode != "nrpt" || g.fw.fingerprint != "lock-in-place" {
				t.Fatalf("settings changed: proxy=%s dns=%s firewall=%s", g.net.mode, g.dns.mode, g.fw.fingerprint)
			}
		})
	}
}

// The same sections over the pinned HTTPS control channel are applied, with nothing refused.
func TestPinnedHTTPSAnswerIsApplied(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	appliance.serve(sectionsFor(realGateway))
	g := enrolledAgent(t, appliance.srv.URL, &b, b.CAPEM)

	g.tick(t)

	if got := g.applied(); !hasAll(got, "proxy", "dns", "firewall", "browser", "dlp") {
		t.Fatalf("applied over the pinned channel: %v, want all five sections", got)
	}
	if g.net.applied[0].GatewayHost != realGateway {
		t.Fatalf("proxy=%+v", g.net.applied[0])
	}
	if gw := g.pipeProxy(); gw != realGateway+":80" {
		t.Fatalf("tray pipe gateway=%q want %s:80", gw, realGateway)
	}
	if ack := appliance.lastAck(t); len(ack.Refused) != 0 {
		t.Fatalf("refused over the pinned channel: %v", ack.Refused)
	}
}

// The sequence of a fresh enrolment. Tick 1 runs on plain HTTP (the :8010 role): the only thing
// taken from it is the signed https:// control address. Tick 2 runs on HTTPS (the :8443 role)
// and sets the proxy. Here :8010 even serves every section (PILOT_HTTP_STRICT=0 or a
// valve-listed device): they are refused, and the PC still ends with its direct proxy.
func TestFreshEnrolmentTakesOnlyTheSignedAddressFromHTTP(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	on8443 := newFakeAppliance(t, &leaf)
	on8443.serve(sectionsFor(realGateway))
	on8010 := newFakeAppliance(t, nil)
	first := sectionsFor(realGateway)
	first.ControlPlaneURL = on8443.srv.URL
	first.ControlPlaneURLSignature = pintest.SignControlPlaneURL(b.Key, on8443.srv.URL)
	on8010.serve(first)
	g := enrolledAgent(t, on8010.srv.URL, &b, b.CAPEM)

	g.tick(t) // tick 1: fetched on plain HTTP

	id, _ := g.app.Store.Load(context.Background())
	if id.Server != on8443.srv.URL {
		t.Fatalf("after tick 1 the agent is on %s, want the signed address %s", id.Server, on8443.srv.URL)
	}
	if got := g.applied(); len(got) != 0 {
		t.Fatalf("tick 1 applied %v from the plain HTTP answer (proxy=%+v)", got, g.net.applied)
	}
	if ack := on8443.lastAck(t); !hasAll(ack.Refused, "network:unauthenticated") {
		t.Fatalf("tick 1 ack (sent to the https address) refused=%v, want network:unauthenticated", ack.Refused)
	}

	g.tick(t) // tick 2: fetched on the pinned HTTPS channel

	if got := g.applied(); !hasAll(got, "proxy", "dns", "firewall", "browser", "dlp") {
		t.Fatalf("after the move to https the PC got %v, want all five sections", got)
	}
	if n := g.net.applied[0]; n.ProxyMode != "direct" || n.GatewayHost != realGateway {
		t.Fatalf("proxy=%+v, want direct to %s", n, realGateway)
	}
	if gw := g.pipeProxy(); gw != realGateway+":80" {
		t.Fatalf("tray pipe gateway=%q", gw)
	}
	if ack := on8443.lastAck(t); len(ack.Refused) != 0 {
		t.Fatalf("tick 2 refused=%v", ack.Refused)
	}
}

// The default appliance (PILOT_HTTP_STRICT=1) serves only the bootstrap view on :8010: version
// and the signed address. Nothing is refused, and the proxy arrives on tick 2 over HTTPS.
func TestFreshEnrolmentWithTheBootstrapView(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	on8443 := newFakeAppliance(t, &leaf)
	on8443.serve(sectionsFor(realGateway))
	on8010 := newFakeAppliance(t, nil)
	on8010.serve(domain.DesiredState{
		Version:                  7,
		ControlPlaneURL:          on8443.srv.URL,
		ControlPlaneURLSignature: pintest.SignControlPlaneURL(b.Key, on8443.srv.URL),
	})
	g := enrolledAgent(t, on8010.srv.URL, &b, b.CAPEM)

	g.tick(t)
	if got := g.applied(); len(got) != 0 {
		t.Fatalf("tick 1 applied %v", got)
	}
	if ack := on8443.lastAck(t); len(ack.Refused) != 0 || ack.ControlPlaneURLRejected {
		t.Fatalf("tick 1 ack: refused=%v rejected=%v", ack.Refused, ack.ControlPlaneURLRejected)
	}
	g.tick(t)
	if len(g.net.applied) != 1 || g.net.applied[0].GatewayHost != realGateway {
		t.Fatalf("tick 2 proxy=%+v, want direct to %s", g.net.applied, realGateway)
	}
}

// Round 3 (review P4): nothing goes to the tray on the pipe until an authenticated answer has been
// taken in this run; then the authenticated intent does.
func TestTrayGetsNoProxyIntentBeforeAnAuthenticatedAnswer(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	on8443 := newFakeAppliance(t, &leaf)
	on8443.serve(sectionsFor(realGateway))
	on8010 := newFakeAppliance(t, nil)
	on8010.serve(sectionsFor(rogueGateway))
	g := enrolledAgent(t, on8010.srv.URL, &b, b.CAPEM)

	if body, ok := g.app.proxyIntent(); ok {
		t.Fatalf("intent sent before any answer: %+v", body)
	}
	g.tick(t) // plain HTTP
	if body, ok := g.app.proxyIntent(); ok {
		t.Fatalf("intent sent after a plain HTTP answer only: %+v", body)
	}

	if err := g.app.Store.SetServer(context.Background(), on8443.srv.URL); err != nil {
		t.Fatal(err)
	}
	g2, err := startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	g2.tick(t) // pinned HTTPS
	body, ok := g2.app.proxyIntent()
	if !ok || body.ProxyMode != "direct" || body.DirectGateway != realGateway+":80" {
		t.Fatalf("after an authenticated answer: ok=%v intent=%+v", ok, body)
	}
}
