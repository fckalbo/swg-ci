//go:build linux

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
	"syscall"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L1 item 5 (parity row 4): the control-plane move from the enrolment address
// (http://<data>:8010) to the :8443 TLS control plane, proven on Linux with the Linux store (state
// 0700/0600, token protected at rest): a box-signed address, the 5 s authenticated GET
// /pilot/status probe, the atomic state.json rename, and the first-tick revert when the first
// report over the new address fails. This is shared code (migrate.go, reconcile.go); these tests
// only prove it on Linux and change nothing.

// moveRig: an enrolled agent on the :8010 role (plain HTTP) whose desired state carries a signed
// control_plane_url to the :8443 role (HTTPS, a leaf from the pinned CA).
type moveRig struct {
	b      pintest.Bundle
	before *fakeAppliance
	after  *fakeAppliance // answers for the :8443 role, behind url
	url    string         // the :8443 role's address (https)
	agent  *agentRig

	mu    sync.Mutex
	auths []string // Authorization headers the :8443 role saw on /pilot/status
}

func newMoveRig(t *testing.T, statusDelay time.Duration) *moveRig {
	t.Helper()
	g := &moveRig{b: pintest.New(t, "")}
	leaf := g.b.CA.ServerCert(t)
	g.after = newFakeAppliance(t, &leaf)
	// The :8443 role: the fake appliance's answers behind a front that checks the probe's bearer
	// token (and can be slow). The front is a server of its own: a running server's handler is
	// never changed.
	inner := g.after.srv.Config.Handler
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/pilot/status" {
			g.mu.Lock()
			g.auths = append(g.auths, r.Header.Get("Authorization"))
			g.mu.Unlock()
			if r.Header.Get("Authorization") != "Bearer tok" {
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}
			if statusDelay > 0 {
				select {
				case <-r.Context().Done():
					return
				case <-time.After(statusDelay):
				}
			}
		}
		inner.ServeHTTP(w, r)
	}))
	front.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	front.StartTLS()
	t.Cleanup(front.Close)
	g.url = front.URL

	g.before = newFakeAppliance(t, nil)
	order := sectionsFor("192.0.2.79")
	order.ControlPlaneURL = g.url
	order.ControlPlaneURLSignature = pintest.SignControlPlaneURL(g.b.Key, g.url)
	g.before.serve(order)
	g.after.serve(order)
	g.agent = enrolledAgent(t, g.before.srv.URL, &g.b, g.b.CAPEM)
	// The service's state dir is 0700 (`amastan-agent run` makes it so); the test harness made it
	// with the host's umask.
	if err := os.Chmod(state.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	return g
}

// holdState opens the current state.json. replacedByRename then tells a file replaced by a rename
// (the held file is unlinked, the path names another file) from one rewritten in place. Holding
// it keeps its inode from being reused by a later file.
func holdState(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Open(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func replacedByRename(t *testing.T, held *os.File) bool {
	t.Helper()
	old, err := held.Stat()
	if err != nil {
		t.Fatal(err)
	}
	now, err := os.Stat(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	return !os.SameFile(old, now) && old.Sys().(*syscall.Stat_t).Nlink == 0
}

// stateIsWholeAndPrivate: state.json parses, is 0600 in a 0700 dir, holds no clear token and no
// temp file of a write is left behind.
func stateIsWholeAndPrivate(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("state.json is not whole: %v\n%s", err, raw)
	}
	if _, clear := m["device_token"]; clear {
		t.Fatalf("state.json holds the device token in clear:\n%s", raw)
	}
	if _, ok := m["device_token_enc"]; !ok {
		t.Fatalf("state.json lost the protected token:\n%s", raw)
	}
	if fi, _ := os.Stat(state.Path()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("state.json mode %v, want 0600", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(state.Dir()); fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v, want 0700", fi.Mode().Perm())
	}
	left, _ := filepath.Glob(filepath.Join(state.Dir(), ".state-*"))
	if len(left) != 0 {
		t.Fatalf("a write left temp files: %v", left)
	}
	return m
}

func TestLinuxControlPlaneMovesTo8443AfterTheAuthenticatedProbe(t *testing.T) {
	g := newMoveRig(t, 0)
	held := holdState(t)
	g.agent.tick(t)

	id, _ := g.agent.app.Store.Load(context.Background())
	want, _ := controlplane.ValidateBaseURL(g.url)
	if id.Server != want || !strings.HasPrefix(id.Server, "https://") {
		t.Fatalf("server %q, want the signed :8443 address %q", id.Server, want)
	}
	if id.DeviceToken != "tok" {
		t.Fatalf("token lost in the move: %q", id.DeviceToken)
	}
	g.mu.Lock()
	auths := append([]string(nil), g.auths...)
	g.mu.Unlock()
	if len(auths) != 1 || auths[0] != "Bearer tok" {
		t.Fatalf("the probe must be one authenticated GET /pilot/status, saw %q", auths)
	}
	if len(g.after.acks) == 0 {
		t.Fatal("the first report did not go to the new address")
	}
	if !replacedByRename(t, held) {
		t.Fatal("state.json was rewritten in place, not replaced by a rename")
	}
	stateIsWholeAndPrivate(t)
}

func TestLinuxControlPlaneProbeGivesUpAfterFiveSeconds(t *testing.T) {
	g := newMoveRig(t, 30*time.Second)
	start := time.Now()
	g.agent.tick(t)
	took := time.Since(start)
	if took < 4500*time.Millisecond || took > 12*time.Second {
		t.Fatalf("the probe took %s, want its 5 s deadline", took)
	}
	id, _ := g.agent.app.Store.Load(context.Background())
	if id.Server != g.before.srv.URL {
		t.Fatalf("a probe that timed out moved the agent to %s", id.Server)
	}
	if last := g.before.lastAck(t); last.LastDrift != "control_plane_url_rejected" {
		t.Fatalf("drift %q, want control_plane_url_rejected", last.LastDrift)
	}
	stateIsWholeAndPrivate(t)
}

func TestLinuxFirstTickRevertRestoresTheAddressAndTheClient(t *testing.T) {
	g := newMoveRig(t, 0)
	g.after.mu.Lock()
	g.after.ackFail = true
	g.after.mu.Unlock()
	prev := g.agent.app.Clients.Live()
	held := holdState(t)
	g.agent.tick(t)

	id, _ := g.agent.app.Store.Load(context.Background())
	if id.Server != g.before.srv.URL {
		t.Fatalf("not reverted: server %s", id.Server)
	}
	if g.agent.app.Clients.Live() != prev {
		t.Fatal("the previous control-plane client was not restored")
	}
	if id.DeviceToken != "tok" {
		t.Fatalf("token lost in the revert: %q", id.DeviceToken)
	}
	if !replacedByRename(t, held) {
		t.Fatal("the revert did not replace state.json by a rename")
	}
	stateIsWholeAndPrivate(t)
	if len(g.after.acks) == 0 {
		t.Fatal("the first report was not tried on the new address")
	}
}

// A state.json that cannot be replaced (the write fails) leaves the old file byte for byte and the
// agent on its old address: the move is not half done.
func TestLinuxAFailedStateWriteLeavesTheOldStateWhole(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	g := newMoveRig(t, 0)
	prev := g.agent.app.Clients.Live()
	old, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state.Dir(), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(state.Dir(), 0o700) })
	g.agent.tick(t)
	now, _ := os.ReadFile(state.Path())
	if string(now) != string(old) {
		t.Fatalf("state.json changed although it could not be written:\n%s", now)
	}
	if g.agent.app.Clients.Live() != prev {
		t.Fatal("the client was swapped although the new address was not saved")
	}
	if len(g.after.acks) != 0 {
		t.Fatal("a report went to an address the agent could not save")
	}
}
