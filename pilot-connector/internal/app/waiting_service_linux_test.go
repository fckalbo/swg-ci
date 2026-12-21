//go:build linux

package app

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Merge of programme/r1.1.0 (CTO ruling a): Linux has a token protector (protect_linux.go:
// systemd-creds, else the owner-only key file) and never writes a clear device token
// (store_noclear_linux.go). So the Linux waiting service follows the protected-token rule: a
// clear device_token in state.json is refused, in any folder, and never used; only a
// device_token_enc that opens on this PC is taken. These tests use the real Linux protector.

// logTap collects the standard logger's output for one test.
type logTap struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logTap) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logTap) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func tapLog(t *testing.T) *logTap {
	t.Helper()
	tap := &logTap{}
	prev := log.Writer()
	log.SetOutput(tap)
	t.Cleanup(func() { log.SetOutput(prev) })
	return tap
}

// realLinuxProtector checks that app.New built the Linux store with its own protector.
func realLinuxProtector(t *testing.T, a *App) {
	t.Helper()
	if a.Store == nil || a.Store.UnprotectToken == nil || a.Store.ProtectToken == nil {
		t.Fatal("the Linux store has no token protector")
	}
}

// TestLinuxWaitingServiceClearTokenRule (retargeted from the round-6 clear-token rule): with its
// real protector, a clear device_token in state.json is refused with a log line naming
// state.json, in a root-only 0700 folder as in a 0755 one; the service never wires a client,
// never calls the server it names, never rewrites state.json and applies nothing. A protected
// enrolment written afterwards is taken, so the refusal is the rule, not a stuck service.
func TestLinuxWaitingServiceClearTokenRule(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dirMode os.FileMode
	}{
		{"0700 folder: refused", 0o700},
		{"0755 folder: refused", 0o755},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := pintest.New(t, "")
			leaf := b.CA.ServerCert(t)
			appliance := newFakeAppliance(t, &leaf)
			appliance.serve(sectionsFor(realGateway))
			caPath := freshInstall(t, b.CAPEM)
			identity.ClearProtectorsForTest() // the real Linux protector, not the DPAPI stand-in
			g, err := startAgent(t)
			if err != nil {
				t.Fatalf("app.New on a fresh install: %v", err)
			}
			realLinuxProtector(t, g.app)
			tap := tapLog(t)
			s := startService(t, g.app)
			s.stillUp(t, time.Second, "not enrolled")

			raw, err := json.Marshal(map[string]any{"device_id": "dev-1", "device_token": "tok", "server": appliance.srv.URL, "ca_cert_path": caPath})
			if err != nil {
				t.Fatal(err)
			}
			if err := state.WriteAtomic(state.Path(), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(state.Dir(), tc.dirMode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(state.Dir(), 0o700) })

			// Two looks at a file that no longer changes, then a few more: the service has read it.
			s.stillUp(t, 3*enrolCheckEvery+time.Second, tc.name)
			if !strings.Contains(tap.String(), "state.json holds a clear device_token") {
				t.Fatalf("%s: no refusal naming state.json in the service log:\n%s", tc.name, tap.String())
			}
			if g.app.Clients.Get() != nil {
				t.Fatalf("%s: a control-plane client was wired from a clear device_token", tc.name)
			}
			if fetches, probes := appliance.counts(); fetches != 0 || probes != 0 {
				t.Fatalf("%s: requests to the server a clear token names: fetches=%d probes=%d", tc.name, fetches, probes)
			}
			if got := g.applied(); len(got) != 0 {
				t.Fatalf("%s: the PC was changed on a clear token: %v", tc.name, got)
			}
			after, err := os.ReadFile(state.Path())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw, after) {
				t.Fatalf("%s: the waiting service rewrote state.json:\nwrote %s\nnow   %s", tc.name, raw, after)
			}

			if err := os.Chmod(state.Dir(), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(state.Path()); err != nil {
				t.Fatal(err)
			}
			enrolNow(t, appliance.srv.URL, caPath, b) // the real protector writes device_token_enc
			deadline := time.Now().Add(3*enrolCheckEvery + 2*time.Second)
			for g.app.Clients.Get() == nil {
				if time.Now().After(deadline) {
					t.Fatal("the protected enrolment (device_id + device_token_enc) was not taken")
				}
				select {
				case err := <-s.done:
					t.Fatalf("RunService returned (%v) after the protected enrolment", err)
				case <-time.After(100 * time.Millisecond):
				}
			}
			s.stop(t)
		})
	}
}

// The Linux service on a PC that is not enrolled waits (instead of exiting into the unit's
// Restart= backoff) and returns nil on a stop request (SIGTERM from systemd: ctx cancelled).
func TestLinuxWaitingServiceExitsCleanlyOnStop(t *testing.T) {
	b := pintest.New(t, "")
	freshInstall(t, b.CAPEM)
	identity.ClearProtectorsForTest()
	g, err := startAgent(t)
	if err != nil {
		t.Fatalf("app.New on a fresh install: %v", err)
	}
	realLinuxProtector(t, g.app)
	s := startService(t, g.app)
	s.stillUp(t, 2*enrolCheckEvery+time.Second, "not enrolled")
	if g.app.Clients.Get() != nil {
		t.Fatal("a control-plane client exists before any enrolment")
	}
	stopped := time.Now()
	s.stop(t)
	if took := time.Since(stopped); took > 3*time.Second {
		t.Fatalf("the waiting service took %s to stop", took.Round(100*time.Millisecond))
	}
	if got := g.applied(); len(got) != 0 {
		t.Fatalf("not enrolled, yet the PC was changed: %v", got)
	}
}
