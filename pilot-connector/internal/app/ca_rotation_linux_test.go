//go:build linux

package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// W7-LINUX L3 item 3: CA rotation parity. TestCARotationRemovesOnlyWhatTheAgentInstalled and
// TestAbortClearsStagedInterceptionAndPreservesToken (shared with Windows) replace the OS store
// with recorders. Here the shared enforcer and rotation code drive the REAL Linux trust code
// (ca.Install / ca.Uninstall / ca.VerifyTrusted) against a fake Linux host: after each step the
// system store holds exactly what the Windows Root store would.

type linuxStore struct {
	root string
	uids []uint32 // signed-in desktop users (logind)
}

const (
	updateCACertificates = "/usr/sbin/update-ca-certificates"
	anchorDir            = "/usr/local/share/ca-certificates"
	systemBundle         = "/etc/ssl/certs/ca-certificates.crt"
)

func newLinuxStore(t *testing.T) *linuxStore {
	t.Helper()
	s := &linuxStore{root: t.TempDir()}
	for _, d := range []string{filepath.Dir(updateCACertificates), filepath.Dir(systemBundle)} {
		if err := os.MkdirAll(filepath.Join(s.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{updateCACertificates, systemBundle} {
		if err := os.WriteFile(filepath.Join(s.root, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	restore := ca.SetHostForTest(ca.Host{
		Root: s.root,
		Run: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			if name != updateCACertificates {
				return nil, errors.New("the test host has no " + name)
			}
			return nil, s.rebuild()
		},
		Euid:     func() int { return 0 },
		Now:      time.Now,
		Sessions: func(context.Context) ([]uint32, error) { return s.uids, nil },
		LookupUser: func(context.Context, uint32) (string, string, error) {
			return "", "", errors.New("no users on the test host")
		},
	})
	t.Cleanup(restore)
	return s
}

// rebuild plays update-ca-certificates: every *.crt under the anchor folder into the bundle.
func (s *linuxStore) rebuild() error {
	var out bytes.Buffer
	_ = filepath.WalkDir(filepath.Join(s.root, anchorDir), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".crt") {
			raw, _ := os.ReadFile(path)
			out.Write(raw)
		}
		return nil
	})
	return os.WriteFile(filepath.Join(s.root, systemBundle), out.Bytes(), 0o644)
}

// trusted lists the SHA-256 of every CA in the system bundle, sorted.
func (s *linuxStore) trusted(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.root, systemBundle))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rest := raw; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sum := sha256.Sum256(block.Bytes)
		out = append(out, hex.EncodeToString(sum[:]))
	}
	sort.Strings(out)
	return out
}

func (s *linuxStore) want(t *testing.T, step string, cas ...pintest.CA) {
	t.Helper()
	var w []string
	for _, c := range cas {
		w = append(w, caSHA256(c))
	}
	sort.Strings(w)
	if got := s.trusted(t); strings.Join(got, ",") != strings.Join(w, ",") {
		t.Fatalf("%s: the system store trusts %v, want %v", step, short8(got), short8(w))
	}
}

func short8(sums []string) []string {
	out := make([]string, len(sums))
	for i, s := range sums {
		out[i] = s[:8]
	}
	return out
}

// realLinuxTrust undoes startAgent's recorders: the enforcer uses ca.Install / ca.Uninstall.
func realLinuxTrust(g *agentRig) {
	g.app.trust.Install = nil
	g.app.trust.Uninstall = nil
	g.app.trust.Verify = nil
}

func TestLinuxCARotationThroughTheSharedEnforcerMatchesWindows(t *testing.T) {
	b := pintest.New(t, "")
	ca1, ca2, ca3, ca4 := pintest.NewCA(t, "CA 1"), pintest.NewCA(t, "CA 2"), pintest.NewCA(t, "CA 3"), pintest.NewCA(t, "CA 4")
	oldLeaf := b.CA.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	box.serve(liveOrder(t, b, b.CAPEM))
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
	store := newLinuxStore(t)
	realLinuxTrust(g)

	g.tick(t)
	store.want(t, "enrolled: the bundle CA", b.CA)
	g.tick(t)
	if ack := box.lastAck(t); !ack.CAOK || len(ack.Refused) != 0 {
		t.Fatalf("enrolled: ca_ok=%v refused=%v", ack.CAOK, ack.Refused)
	}

	live := b.CAPEM
	rotate := func(to pintest.CA) {
		t.Helper()
		box.serve(rotationOrder(t, b, live, to))
		g.tick(t)
		box.serve(liveOrder(t, b, to.PEM))
		box.useCert(to.ServerCert(t))
		g.tick(t)
		if got := pinnedCA(t); got != caSHA256(to) {
			t.Fatalf("not promoted to %s: pinned %s", caSHA256(to), got)
		}
		g.tick(t)
		realLinuxTrust(g)
		live = to.PEM
	}
	rotate(ca1)
	store.want(t, "first rotation: the bundle CA (the installer's) stays", b.CA, ca1)
	rotate(ca2)
	store.want(t, "second rotation: CA 1 came in as a next CA and leaves", b.CA, ca2)
	if ack := box.lastAck(t); !ack.CAOK {
		t.Fatalf("after the second rotation ca_ok=%v", ack.CAOK)
	}

	box.serve(rotationOrder(t, b, live, ca3))
	g.tick(t)
	store.want(t, "CA 3 staged", b.CA, ca2, ca3)
	box.serve(rotationOrder(t, b, live, ca4)) // the box staged another CA instead
	g.tick(t)
	store.want(t, "CA 4 staged instead: CA 3 leaves", b.CA, ca2, ca4)
	box.serve(liveOrder(t, b, live)) // abort
	g.tick(t)
	store.want(t, "aborted: CA 4 leaves", b.CA, ca2)
}

// The interception CA and its staged successor each get their own place in the store; an abort
// takes the staged interception CA out again (dropNextInterception).
func TestLinuxInterceptionCAAndItsNextLikeWindows(t *testing.T) {
	b := pintest.New(t, "")
	inter := pintest.NewCA(t, "Amastan Interception CA")
	nextCA := pintest.NewCA(t, "Next Appliance CA")
	nextInter := pintest.NewCA(t, "Amastan Interception CA") // same name, new key
	oldLeaf := b.CA.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	withInter := func() domain.DesiredState {
		ds := liveOrder(t, b, b.CAPEM)
		ds.Trust = pintest.SignTrust(b.Key, domain.TrustPolicy{CAFingerprint: ds.Trust.CAFingerprint, CACertPEM: string(b.CAPEM), InterceptionCAPEM: string(inter.PEM)})
		return ds
	}
	box.serve(withInter())
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
	store := newLinuxStore(t)
	realLinuxTrust(g)

	g.tick(t)
	store.want(t, "appliance and interception CA", b.CA, inter)
	g.tick(t)
	if ack := box.lastAck(t); !ack.CAOK || len(ack.Refused) != 0 {
		t.Fatalf("ca_ok=%v refused=%v", ack.CAOK, ack.Refused)
	}

	order := withInter()
	next := pintest.SignTrustNext(b.Key, domain.NextCAPolicy{CACertPEM: string(nextCA.PEM), CASHA256: caSHA256(nextCA), InterceptionCAPEM: string(nextInter.PEM)})
	order.Trust.NextCA = &next
	box.serve(order)
	g.tick(t)
	store.want(t, "staged: four CAs, four entries", b.CA, inter, nextCA, nextInter)

	box.serve(withInter()) // abort
	g.tick(t)
	store.want(t, "aborted: the staged appliance and interception CAs leave", b.CA, inter)
}

// A desktop user is signed in and L4's session helper has not reported their Chrome NSS yet:
// ca_ok stays false, but the machine-wide part (system store, Firefox policy) must still get
// every CA the shared enforcer installs. The enforcer stops at the first install error, so an
// install that failed on the per-user step would hold back the interception CA and the staged
// next interception CA (applyLive and stageNext both return before them).
func TestLinuxDesktopUserWithoutTheHelperStillGetsEveryCAMachineWide(t *testing.T) {
	b := pintest.New(t, "")
	inter := pintest.NewCA(t, "Amastan Interception CA")
	nextCA := pintest.NewCA(t, "Next Appliance CA")
	nextInter := pintest.NewCA(t, "Amastan Interception CA")
	oldLeaf := b.CA.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	withInter := func() domain.DesiredState {
		ds := liveOrder(t, b, b.CAPEM)
		ds.Trust = pintest.SignTrust(b.Key, domain.TrustPolicy{CAFingerprint: ds.Trust.CAFingerprint, CACertPEM: string(b.CAPEM), InterceptionCAPEM: string(inter.PEM)})
		return ds
	}
	box.serve(withInter())
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
	store := newLinuxStore(t)
	store.uids = []uint32{1000}
	realLinuxTrust(g)

	g.tick(t)
	g.tick(t)
	store.want(t, "desktop user, no helper yet: appliance and interception CA machine-wide", b.CA, inter)
	if ack := box.lastAck(t); ack.CAOK {
		t.Fatal("no helper report for uid 1000: ca_ok must be false")
	}

	order := withInter()
	next := pintest.SignTrustNext(b.Key, domain.NextCAPolicy{CACertPEM: string(nextCA.PEM), CASHA256: caSHA256(nextCA), InterceptionCAPEM: string(nextInter.PEM)})
	order.Trust.NextCA = &next
	box.serve(order)
	g.tick(t)
	g.tick(t)
	store.want(t, "desktop user, no helper yet: staged CAs machine-wide", b.CA, inter, nextCA, nextInter)

	// The helper reports every CA trusted in the user's Chrome NSS: ca_ok follows.
	var sums []string
	for _, c := range []pintest.CA{b.CA, inter, nextCA, nextInter} {
		sums = append(sums, caSHA256(c))
	}
	report := ca.NSSReport{Databases: []ca.NSSDatabase{{Browser: "chrome/chromium (deb)", Path: "/home/u/.pki/nssdb", Install: true, Trusted: sums}}}
	if err := ca.RecordNSSReport(1000, report); err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	g.tick(t)
	if ack := box.lastAck(t); !ack.CAOK {
		t.Fatalf("the helper reported every CA: ca_ok=%v refused=%v", ack.CAOK, ack.Refused)
	}
}
