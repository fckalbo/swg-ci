//go:build linux

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// W7-LINUX L3 test rig. Everything the Linux trust code touches goes through Host: here Root is a
// temp tree, update-ca-certificates and certutil are fakes written in Go, and the uid, clock and
// signed-in users are set by the test. No test runs a real trust tool, sudo or runuser, or writes
// outside t.TempDir().

type fakeLinux struct {
	t       *testing.T
	root    string
	mu      sync.Mutex
	ran     []string // every tool the code ran, "name args"
	storeOK string   // update-ca-certificates: "works" rebuilds the bundle, "noop" exits 0 and does nothing, "fail" exits 1
	euid    int
	now     time.Time
	uids    []uint32
	sessErr error
	users   map[uint32][2]string // uid -> name, home
	nss     *fakeNSS
}

func newFakeLinux(t *testing.T) *fakeLinux {
	t.Helper()
	f := &fakeLinux{
		t:       t,
		root:    t.TempDir(),
		storeOK: "works",
		euid:    0,
		now:     time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		users:   map[uint32][2]string{},
		nss:     newFakeNSS(),
	}
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("HOME", t.TempDir()) // never the developer's home or NSS database
	f.mkfile(debianTool, "#!/bin/sh\n# stand-in: the test's Go fake runs instead\n")
	f.mkdir(filepath.Dir(debianBundle))
	f.mkfile(debianBundle, "")
	restore := SetHostForTest(Host{
		Root: f.root,
		Run:  f.run,
		Euid: func() int { return f.euid },
		Now:  func() time.Time { return f.now },
		Sessions: func(context.Context) ([]uint32, error) {
			return append([]uint32(nil), f.uids...), f.sessErr
		},
		LookupUser: func(_ context.Context, uid uint32) (string, string, error) {
			u, ok := f.users[uid]
			if !ok {
				return "", "", fmt.Errorf("no passwd entry for %d", uid)
			}
			return u[0], u[1], nil
		},
	})
	t.Cleanup(restore)
	return f
}

func (f *fakeLinux) path(real string) string { return filepath.Join(f.root, real) }

func (f *fakeLinux) mkdir(real string) {
	f.t.Helper()
	if err := os.MkdirAll(f.path(real), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeLinux) mkfile(real, body string) {
	f.t.Helper()
	f.mkdir(filepath.Dir(real))
	if err := os.WriteFile(f.path(real), []byte(body), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeLinux) read(real string) string {
	f.t.Helper()
	raw, err := os.ReadFile(f.path(real))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

func (f *fakeLinux) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ran...)
}

func (f *fakeLinux) resetCommands() {
	f.mu.Lock()
	f.ran = nil
	f.mu.Unlock()
}

func (f *fakeLinux) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.ran = append(f.ran, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	f.mu.Unlock()
	switch name {
	case debianTool:
		switch f.storeOK {
		case "works":
			return nil, f.rebuildBundle()
		case "noop":
			return nil, nil
		}
		return nil, errors.New("update-ca-certificates: exit status 1")
	case certutilTool:
		return f.nss.Run(ctx, args...)
	case runuserTool:
		if len(args) < 4 || args[0] != "-u" || args[2] != "--" || args[3] != certutilTool {
			return nil, fmt.Errorf("unexpected runuser call %q", args)
		}
		f.nss.mu.Lock()
		f.nss.asUser = append(f.nss.asUser, args[1])
		f.nss.mu.Unlock()
		return f.nss.Run(ctx, args[4:]...)
	}
	return nil, fmt.Errorf("the test host has no tool %s", name)
}

// rebuildBundle plays update-ca-certificates: the distro's CAs (distroCA, one unrelated root) plus
// every *.crt under the local anchor folder, as one PEM bundle.
func (f *fakeLinux) rebuildBundle() error {
	var out bytes.Buffer
	out.Write(distroCA)
	anchors := f.path(debianAnchorDir)
	_ = filepath.WalkDir(anchors, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".crt") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			out.Write(raw)
		}
		return nil
	})
	return os.WriteFile(f.path(debianBundle), out.Bytes(), 0o644)
}

// bundleHolds reads the fake system bundle.
func (f *fakeLinux) bundleHolds(der []byte) bool {
	return fileHoldsDER(f.path(debianBundle), der)
}

// anchorFiles lists the files in the fake anchor folder (names only, sorted).
func (f *fakeLinux) anchorFiles() []string {
	var out []string
	entries, _ := os.ReadDir(f.path(debianAnchorDir))
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func (f *fakeLinux) installFirefox(flavour string) {
	f.t.Helper()
	for _, fl := range firefoxFlavours {
		if fl.name == flavour {
			f.mkfile(fl.marker, "")
			return
		}
	}
	f.t.Fatalf("no Firefox flavour %q", flavour)
}

// testCA is a CA certificate in a file named like the agent's file for its role.
type testCA struct {
	path string
	der  []byte
	pem  []byte
	sum  string
	sha1 string
}

func newTestCA(t *testing.T, cn, fileName string) testCA {
	t.Helper()
	return makeCert(t, cn, fileName, true)
}

func makeCert(t *testing.T, cn, fileName string, isCA bool) testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	path := filepath.Join(t.TempDir(), fileName)
	if err := os.WriteFile(path, p, 0o644); err != nil {
		t.Fatal(err)
	}
	return testCA{path: path, der: der, pem: p, sum: sha256Hex(der), sha1: sha1Hex(der)}
}

var (
	distroOnce sync.Once
	distroCA   []byte
)

func init() {
	distroOnce.Do(func() {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Distro Root CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		distroCA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	})
}

// fakeNSS is certutil over in-memory NSS databases: -N, -L, -L -n -a, -A, -D, as certutil prints
// and fails. mergeSubject plays NSS filing a second certificate with the same subject under the
// nickname the first one has.
type fakeNSS struct {
	mu           sync.Mutex
	dbs          map[string]*fakeDB
	mergeSubject bool
	calls        []string
	asUser       []string
}

type fakeDB struct{ certs []fakeNSSCert }

type fakeNSSCert struct {
	nick, trust string
	der         []byte
	subject     string
}

func newFakeNSS() *fakeNSS { return &fakeNSS{dbs: map[string]*fakeDB{}} }

// open creates a database on disk (cert9.db) and in memory, as a browser's first run does.
func (n *fakeNSS) open(t *testing.T, dir string) *fakeDB {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	db := &fakeDB{}
	n.dbs[dir] = db
	return db
}

func (n *fakeNSS) put(dir, nick, trust string, der []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	c, _ := x509.ParseCertificate(der)
	n.dbs[dir].certs = append(n.dbs[dir].certs, fakeNSSCert{nick: nick, trust: trust, der: der, subject: c.Subject.String()})
}

func (n *fakeNSS) holds(dir string, der []byte) (nick, trust string, ok bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	db := n.dbs[dir]
	if db == nil {
		return "", "", false
	}
	for _, c := range db.certs {
		if bytes.Equal(c.der, der) {
			return c.nick, c.trust, true
		}
	}
	return "", "", false
}

func (n *fakeNSS) count(dir string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	if db := n.dbs[dir]; db != nil {
		return len(db.certs)
	}
	return 0
}

func (n *fakeNSS) Run(_ context.Context, args ...string) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, strings.Join(args, " "))
	opt := map[string]string{}
	var flags []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-d", "-n", "-t", "-i":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("certutil: %s needs a value", a)
			}
			opt[a] = args[i+1]
			i++
		default:
			flags = append(flags, a)
		}
	}
	dir, ok := strings.CutPrefix(opt["-d"], "sql:")
	if !ok {
		return nil, fmt.Errorf("certutil: only sql: databases in this fake, got %q", opt["-d"])
	}
	has := func(f string) bool {
		for _, x := range flags {
			if x == f {
				return true
			}
		}
		return false
	}
	if has("-N") {
		if _, err := os.Stat(dir); err != nil {
			return nil, fmt.Errorf("certutil: %s: no such directory", dir)
		}
		_ = os.WriteFile(filepath.Join(dir, "cert9.db"), []byte("fake"), 0o600)
		n.dbs[dir] = &fakeDB{}
		return nil, nil
	}
	db := n.dbs[dir]
	if db == nil {
		return nil, errors.New("certutil: function failed: SEC_ERROR_BAD_DATABASE: security library: bad database.")
	}
	switch {
	case has("-L") && opt["-n"] == "":
		var b strings.Builder
		b.WriteString("\nCertificate Nickname                                         Trust Attributes\n")
		b.WriteString("                                                             SSL,S/MIME,JAR/XPI\n\n")
		for _, c := range db.certs {
			fmt.Fprintf(&b, "%-60s %s\n", c.nick, c.trust)
		}
		return []byte(b.String()), nil
	case has("-L"):
		var b bytes.Buffer
		for _, c := range db.certs {
			if c.nick == opt["-n"] {
				b.Write(certPEM(c.der))
			}
		}
		if b.Len() == 0 {
			return nil, fmt.Errorf("certutil: Could not find cert: %s", opt["-n"])
		}
		return b.Bytes(), nil
	case has("-A"):
		raw, err := os.ReadFile(opt["-i"])
		if err != nil {
			return nil, err
		}
		cs := certsIn(raw)
		if len(cs) != 1 {
			return nil, errors.New("certutil: unable to decode certificate")
		}
		for i := range db.certs {
			if bytes.Equal(db.certs[i].der, cs[0].Raw) {
				db.certs[i].trust = opt["-t"]
				return nil, nil
			}
		}
		nick := opt["-n"]
		if n.mergeSubject {
			for _, c := range db.certs {
				if c.subject == cs[0].Subject.String() {
					nick = c.nick
				}
			}
		}
		db.certs = append(db.certs, fakeNSSCert{nick: nick, trust: opt["-t"], der: cs[0].Raw, subject: cs[0].Subject.String()})
		return nil, nil
	case has("-D"):
		for i, c := range db.certs {
			if c.nick == opt["-n"] {
				db.certs = append(db.certs[:i], db.certs[i+1:]...)
				return nil, nil
			}
		}
		return nil, fmt.Errorf("certutil: could not find certificate named %q", opt["-n"])
	}
	return nil, fmt.Errorf("certutil: unsupported call %q", args)
}

// report records a session helper's report for uid, received now.
func (f *fakeLinux) report(t *testing.T, uid uint32, rep NSSReport) {
	t.Helper()
	if err := RecordNSSReport(uid, rep); err != nil {
		t.Fatal(err)
	}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func containsSub(list []string, sub string) bool {
	for _, v := range list {
		if strings.Contains(v, sub) {
			return true
		}
	}
	return false
}
