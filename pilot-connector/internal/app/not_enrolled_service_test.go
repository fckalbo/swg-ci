package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/health"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W6F-INSTALL-R3 (P1 INSTALL-FRESH-PC, confirmed live on a clean Windows 11 PC): on a PC that was
// never enrolled, RunService returned "not enrolled" at once. The service stopped itself (SCM 1066,
// code 1, then the restart loop) while the installer's readiness check needs it Running with its
// pipe before anyone can enrol, so install-then-enrol, the silent install, the MSI and the setup
// wizard all failed on a fresh PC. These tests run RunService as the service does (app.New on the
// state directory, the OS enforcers replaced by recorders) on the state an install leaves.

// freshInstall leaves what Install-SWG-Agent.ps1 leaves before any enrolment: the CA file and a
// state.json that holds only its path (`swg-agent-cli install-ca`). Returns the CA file path.
func freshInstall(t *testing.T, caPEM []byte) string {
	t.Helper()
	dpapiStandIn(t)
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("HOME", t.TempDir()) // never the developer's trust store
	t.Setenv("PILOT_CA_CERT", "")
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "")
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(state.File{CACertPath: caPath}); err != nil {
		t.Fatal(err)
	}
	return caPath
}

// dpapiStandIn replaces Windows DPAPI (F-208): as on Windows, `swg-agent-cli enroll` writes the
// device token only in its protected form (device_token_enc), never in clear.
func dpapiStandIn(t *testing.T) {
	t.Helper()
	identity.SetProtectorsForTest(
		func(plain []byte) ([]byte, error) { return append([]byte("DPAPI:"), plain...), nil },
		func(blob []byte) ([]byte, error) {
			if !bytes.HasPrefix(blob, []byte("DPAPI:")) {
				return nil, errors.New("not a DPAPI blob of this machine")
			}
			return blob[len("DPAPI:"):], nil
		},
	)
	t.Cleanup(identity.ClearProtectorsForTest)
}

// enrolNow writes what `swg-agent-cli enroll` writes after a successful enrolment, in its order
// (cmd/swg-agent-cli cmdEnroll): identity, appliance pin, then the counters and cached state reset.
func enrolNow(t *testing.T, server, caPath string, b pintest.Bundle) {
	t.Helper()
	ctx := context.Background()
	store := identity.NewStore()
	if err := store.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: server, CACertPath: caPath}); err != nil {
		t.Fatal(err)
	}
	if err := store.SavePin(ctx, b.Pin); err != nil {
		t.Fatal(err)
	}
	if err := state.PatchKeys(nil, "signed_counters", "applied_version", "desired_state_json"); err != nil {
		t.Fatal(err)
	}
}

// serviceRun is RunService started the way the service manager starts it.
type serviceRun struct {
	done   chan error
	cancel context.CancelFunc
}

func startService(t *testing.T, a *App) *serviceRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &serviceRun{done: make(chan error, 1), cancel: cancel}
	go func() { s.done <- a.RunService(ctx) }()
	t.Cleanup(cancel)
	return s
}

// stillUp fails the test when RunService returns within d.
func (s *serviceRun) stillUp(t *testing.T, d time.Duration, what string) {
	t.Helper()
	select {
	case err := <-s.done:
		t.Fatalf("%s: RunService returned (%v): the service stops itself", what, err)
	case <-time.After(d):
	}
}

// stop is the service manager's stop request; RunService must return nil.
func (s *serviceRun) stop(t *testing.T) {
	t.Helper()
	s.cancel()
	select {
	case err := <-s.done:
		if err != nil {
			t.Fatalf("RunService on a stop request: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RunService did not return after the stop request")
	}
}

// pipeHealth is the health.get answer the tray and `swg-agent-cli status` get on the named pipe.
func pipeHealth(t *testing.T, a *App) ipc.HealthBody {
	t.Helper()
	reply, err := a.handleIPC(ipc.Message{Type: ipc.TypeHealthGet, ID: "t"})
	if err != nil || reply == nil || reply.Type != ipc.TypeHealth {
		t.Fatalf("health.get on the pipe: reply=%v err=%v", reply, err)
	}
	var h ipc.HealthBody
	if err := json.Unmarshal(reply.Body, &h); err != nil {
		t.Fatal(err)
	}
	return h
}

// Not enrolled: the service stays up and its pipe answers that it is not enrolled. Nothing else
// runs: no control-plane client, no proxy, DNS, firewall, browser or DLP change, no CA install and
// no write to state.json, across several looks at state.json.
func TestServiceStaysUpWhenNotEnrolled(t *testing.T) {
	b := pintest.New(t, "")
	freshInstall(t, b.CAPEM)
	before, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	g, err := startAgent(t)
	if err != nil {
		t.Fatalf("app.New on a fresh install: %v", err)
	}
	var caInstalls atomic.Int32
	if te, ok := g.app.Reconciler.Trust.(*trust.Enforcer); ok {
		te.Install = func(string, bool) error { caInstalls.Add(1); return nil }
	}

	s := startService(t, g.app)
	s.stillUp(t, 5*time.Second, "not enrolled")

	if h := pipeHealth(t, g.app); h.DeviceID != "" || h.Overall != "not_enrolled" {
		t.Fatalf("pipe health while not enrolled: device_id=%q overall=%q, want \"\" and not_enrolled", h.DeviceID, h.Overall)
	}
	if g.app.Clients.Get() != nil {
		t.Fatal("a control-plane client exists before any enrolment")
	}
	if got := g.applied(); len(got) != 0 {
		t.Fatalf("not enrolled, yet the PC was changed: %v", got)
	}
	if n := caInstalls.Load(); n != 0 {
		t.Fatalf("not enrolled, yet a CA was installed %d time(s)", n)
	}
	after, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("state.json changed while not enrolled:\nbefore %s\nafter  %s", before, after)
	}
	s.stop(t)
}

// An enrolment made while the service runs (Enroll-SWG-Agent.ps1, the MSI, the setup wizard, or
// the CLI by hand) starts reconciling within a few seconds, with no service restart.
func TestServiceStartsReconcilingAfterEnrolmentWithoutRestart(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	appliance.serve(sectionsFor(realGateway))
	caPath := freshInstall(t, b.CAPEM)
	g, err := startAgent(t)
	if err != nil {
		t.Fatalf("app.New on a fresh install: %v", err)
	}

	s := startService(t, g.app)
	s.stillUp(t, time.Second, "not enrolled")
	if fetches, probes := appliance.counts(); fetches != 0 || probes != 0 {
		t.Fatalf("requests before any enrolment: fetches=%d probes=%d", fetches, probes)
	}

	enrolNow(t, appliance.srv.URL, caPath, b)
	enrolled := time.Now()
	for {
		appliance.mu.Lock()
		acks := len(appliance.acks)
		appliance.mu.Unlock()
		if acks > 0 {
			break
		}
		select {
		case err := <-s.done:
			t.Fatalf("RunService returned (%v) after the enrolment", err)
		case <-time.After(100 * time.Millisecond):
		}
		if time.Since(enrolled) > 15*time.Second {
			t.Fatalf("no reconcile %s after the enrolment: the service did not pick it up without a restart", time.Since(enrolled).Round(time.Second))
		}
	}
	took := time.Since(enrolled)
	t.Logf("first reconcile report reached the appliance %s after the enrolment", took.Round(100*time.Millisecond))
	if took > 8*time.Second {
		t.Fatalf("the first reconcile came %s after the enrolment, want within a few seconds", took.Round(100*time.Millisecond))
	}
	if intent, ok := g.app.proxyIntent(); !ok || intent.DirectGateway != realGateway+":80" {
		t.Fatalf("tray proxy intent after the enrolment: ok=%v gateway=%q", ok, intent.DirectGateway)
	}
	// After the merge with the release line's honest health word (W7-HEALTH-FAKE-OK): once enrolled,
	// health.Overall decides from the checks this run published and the last accepted heartbeat
	// (here "degraded": the rig's CA check does not pass), never "not_enrolled" and never a fixed "ok".
	h := pipeHealth(t, g.app)
	sum := domain.TelemetrySummary{ProxyOK: h.ProxyOK, CAOK: h.CAOK, DNSOK: h.DNSOK, BrowserOK: h.BrowserOK}
	want := health.Overall(sum, true, h.LastHeartbeat, time.Now(), health.StaleAfter(g.app.Cfg.ReconcileEvery))
	if h.DeviceID != "dev-1" || h.Overall == "not_enrolled" || h.Overall != want {
		t.Fatalf("pipe health after the enrolment: device_id=%q overall=%q, want dev-1 and %q (health.Overall of its own checks)", h.DeviceID, h.Overall, want)
	}
	t.Logf("pipe health after the enrolment: overall=%s", h.Overall)
	s.stop(t)
}

// A state.json that cannot be read is an error the service stops with, never "not enrolled": at
// start (app.New, as before) and while the service waits for an enrolment.
func TestUnreadableStateIsAnErrorNotNotEnrolled(t *testing.T) {
	const corrupt = "{not json"
	t.Run("at start", func(t *testing.T) {
		freshInstall(t, pintest.CAPEM(t, "Test Appliance CA"))
		if err := os.WriteFile(state.Path(), []byte(corrupt), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := startAgent(t); err == nil || strings.Contains(err.Error(), "not enrolled") {
			t.Fatalf("app.New on a corrupt state.json: %v, want the read error", err)
		}
	})
	for _, tc := range []struct {
		name  string
		write func(t *testing.T)
	}{
		{"corrupt while waiting", func(t *testing.T) {
			if err := os.WriteFile(state.Path(), []byte(corrupt), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreadable while waiting", func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("root reads a file whatever its mode")
			}
			p := state.Path()
			if err := os.WriteFile(p+".new", []byte(`{"device_id":"dev-1"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p+".new", 0); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(p+".new", p); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			freshInstall(t, pintest.CAPEM(t, "Test Appliance CA"))
			g, err := startAgent(t)
			if err != nil {
				t.Fatalf("app.New on a fresh install: %v", err)
			}
			s := startService(t, g.app)
			tc.write(t)
			select {
			case err := <-s.done:
				if err == nil || strings.Contains(err.Error(), "not enrolled") || !strings.Contains(err.Error(), "state.json") {
					t.Fatalf("RunService on a state.json it cannot read: %v, want an error naming state.json, never \"not enrolled\"", err)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("RunService kept running on a state.json it cannot read")
			}
		})
	}
}

// W6F-INSTALL-R5 (P2, F-227): the waiting service took any state.json with a token and a server as
// an enrolment, a clear device_token included, and Store.Load then protected that clear token as
// SYSTEM. Every enrolment (`swg-agent-cli enroll`, elevated) writes device_id and the token only in
// its DPAPI form (device_token_enc). The waiting service takes nothing else: no clear token, no
// state without device_id, no blob this machine cannot open. It wires no client, sends nothing and
// leaves state.json as it is; then the real enrolment is taken.
func TestWaitingServiceTakesOnlyAProtectedEnrolment(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	appliance.serve(sectionsFor(realGateway))
	caPath := freshInstall(t, b.CAPEM)
	g, err := startAgent(t)
	if err != nil {
		t.Fatalf("app.New on a fresh install: %v", err)
	}
	s := startService(t, g.app)
	srv := appliance.srv.URL
	enc := base64.StdEncoding.EncodeToString([]byte("DPAPI:tok"))
	notOurs := base64.StdEncoding.EncodeToString([]byte("another machine's blob"))
	for _, tc := range []struct {
		name string
		doc  map[string]any
	}{
		{"clear device_token", map[string]any{"device_id": "dev-1", "device_token": "tok", "server": srv, "ca_cert_path": caPath}},
		{"clear and protected token", map[string]any{"device_id": "dev-1", "device_token": "tok", "device_token_enc": enc, "server": srv, "ca_cert_path": caPath}},
		{"protected token without device_id", map[string]any{"device_token_enc": enc, "server": srv, "ca_cert_path": caPath}},
		{"a blob this machine cannot open", map[string]any{"device_id": "dev-1", "device_token_enc": notOurs, "server": srv, "ca_cert_path": caPath}},
	} {
		raw, err := json.Marshal(tc.doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := state.WriteAtomic(state.Path(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		// Two looks at a file that no longer changes: the service has read it.
		s.stillUp(t, 2*enrolCheckEvery+time.Second, tc.name)
		if g.app.Clients.Get() != nil {
			t.Fatalf("%s: the waiting service took it as an enrolment (control-plane client wired)", tc.name)
		}
		if fetches, probes := appliance.counts(); fetches != 0 || probes != 0 {
			t.Fatalf("%s: requests to the server it names: fetches=%d probes=%d", tc.name, fetches, probes)
		}
		after, err := os.ReadFile(state.Path())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, after) {
			t.Fatalf("%s: the waiting service rewrote state.json (a clear token protected as SYSTEM):\nwrote %s\nnow   %s", tc.name, raw, after)
		}
	}

	enrolNow(t, srv, caPath, b)
	deadline := time.Now().Add(3*enrolCheckEvery + 2*time.Second)
	for g.app.Clients.Get() == nil {
		if time.Now().After(deadline) {
			t.Fatal("the real enrolment (device_id + device_token_enc) was not taken")
		}
		select {
		case err := <-s.done:
			t.Fatalf("RunService returned (%v) after the enrolment", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	s.stop(t)
}

// W6F-INSTALL-R5 (P2, untested settle): the waiting service reads state.json only once its stamp is
// the same on two looks in a row. Here a writer that is not atomic (or a copy in progress) grows the
// file across several looks, every prefix incomplete: no read (a read would fail on the incomplete
// JSON and stop the service), no client, no request. Then the complete file stays put: it is taken,
// and no sooner than the second look after the last write. Replacing the two-look check with "read
// on the first new stamp" fails this test (checked by mutation, report round 5).
func TestWaitingServiceReadsOnlyASettledStateFile(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	appliance.serve(sectionsFor(realGateway))
	caPath := freshInstall(t, b.CAPEM)
	fresh, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	enrolNow(t, appliance.srv.URL, caPath, b) // the complete file, as the CLI leaves it
	full, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state.Path(), fresh, 0o600); err != nil { // back to the fresh install
		t.Fatal(err)
	}
	g, err := startAgent(t)
	if err != nil {
		t.Fatalf("app.New on a fresh install: %v", err)
	}
	s := startService(t, g.app)

	const every = 700 * time.Millisecond // several writes between two looks
	growing := time.Now().Add(3*enrolCheckEvery + time.Second)
	for n := 1; time.Now().Before(growing); n++ {
		cut := len(full) * n / 16
		if cut >= len(full)-1 {
			t.Fatalf("test: the file would be complete after %d writes", n)
		}
		if err := os.WriteFile(state.Path(), full[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-s.done:
			t.Fatalf("RunService returned (%v) while state.json was still being written: it read a file that had not settled", err)
		case <-time.After(every):
		}
		if g.app.Clients.Get() != nil {
			t.Fatal("a control-plane client was wired from a state.json still being written")
		}
	}
	if fetches, probes := appliance.counts(); fetches != 0 || probes != 0 {
		t.Fatalf("requests while state.json was still being written: fetches=%d probes=%d", fetches, probes)
	}

	if err := os.WriteFile(state.Path(), full, 0o600); err != nil {
		t.Fatal(err)
	}
	written := time.Now()
	for g.app.Clients.Get() == nil {
		if time.Since(written) > 3*enrolCheckEvery+2*time.Second {
			t.Fatal("the complete state.json was not taken once it stopped changing")
		}
		select {
		case err := <-s.done:
			t.Fatalf("RunService returned (%v) on the complete state.json", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	if took := time.Since(written); took < enrolCheckEvery-200*time.Millisecond {
		t.Fatalf("the complete state.json was taken %s after its write: before a second look (looks are %s apart)", took.Round(10*time.Millisecond), enrolCheckEvery)
	}
	s.stop(t)
}
