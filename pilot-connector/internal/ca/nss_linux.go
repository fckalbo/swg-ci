//go:build linux

package ca

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Chrome, Chromium, Edge and Brave on Linux trust locally added CAs from the user's NSS database
// (~/.pki/nssdb; the Chromium snap has its own under ~/snap/chromium/current), not from the system
// store. Only the user can change it, so the session helper (W7-LINUX L4) runs ApplyNSS in the
// user's session with the order the service sends (CurrentNSSOrder) and sends the report back; the
// service keeps it (RecordNSSReport) and counts it in ca_ok (nssHolds).

// Certutil runs NSS certutil (package libnss3-tools). The helper uses ExecCertutil; purge uses
// runuser so it runs as the user; tests use a fake.
type Certutil interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

// ExecCertutil runs /usr/bin/certutil as the calling user.
type ExecCertutil struct{}

func (ExecCertutil) Run(ctx context.Context, args ...string) ([]byte, error) {
	if !exists(sysPath(certutilTool)) {
		return nil, errors.New("certutil is not installed (package libnss3-tools)")
	}
	return host.Run(ctx, certutilTool, args...)
}

// runuserCertutil runs certutil as another user (purge runs as root and must not create root-owned
// files in a user's database).
type runuserCertutil struct{ user string }

func (r runuserCertutil) Run(ctx context.Context, args ...string) ([]byte, error) {
	return host.Run(ctx, runuserTool, append([]string{"-u", r.user, "--", certutilTool}, args...)...)
}

// NSSOrder is what the service sends the session helper: the CAs every Chrome-family database of
// the user must trust, and the ones the agent took out of the machine, to take out of the user's
// databases too (Firefox profiles included: Firefox keeps what a policy installed).
type NSSOrder struct {
	Trust  []NSSCA `json:"trust"`
	Remove []NSSCA `json:"remove,omitempty"`
}

// NSSCA names one CA by its SHA-256 (hex of the DER). PEM is set for Trust only. The nickname is
// informative: the helper computes its own from the certificate.
type NSSCA struct {
	SHA256   string `json:"sha256"`
	Nickname string `json:"nickname,omitempty"`
	PEM      string `json:"pem,omitempty"`
}

// NSSReport is what the helper sends back after ApplyNSS.
type NSSReport struct {
	CheckedAt string        `json:"checked_at"`
	Databases []NSSDatabase `json:"databases"`
	Invalid   []string      `json:"invalid,omitempty"` // order entries refused: not a CA, SHA-256 mismatch, bad PEM
	Left      []string      `json:"left,omitempty"`    // appliance-named certificates the agent did not add, or could not safely remove
}

// NSSDatabase is the result for one NSS database.
type NSSDatabase struct {
	Browser string `json:"browser"`
	Path    string `json:"path"`
	// Install: a Chrome-family database the agent trusts its CAs in. False: a Firefox profile,
	// where the agent only removes (Firefox installs from its policy).
	Install    bool              `json:"install"`
	Created    bool              `json:"created,omitempty"`
	Trusted    []string          `json:"trusted,omitempty"` // ordered CAs it trusts for websites, read back after any change
	Added      []string          `json:"added,omitempty"`
	Missing    map[string]string `json:"missing,omitempty"` // SHA-256 -> why it is not trusted
	Removed    []string          `json:"removed,omitempty"`
	NotRemoved map[string]string `json:"not_removed,omitempty"`
	Error      string            `json:"error,omitempty"`
}

const (
	nssReportMaxAge = 5 * time.Minute // the helper re-reports on every order (each reconcile tick)
	nssMaxOrder     = 64
	nssMaxDatabases = 32
)

// chromeFamilyDebs are the .deb browsers that read ~/.pki/nssdb; when one is installed the helper
// creates the database if the browser has not run yet (the browser would create the same one).
var chromeFamilyDebs = []string{
	"/opt/google/chrome/chrome",
	"/opt/google/chrome-beta/chrome",
	"/opt/google/chrome-unstable/chrome",
	"/usr/lib/chromium/chromium",
	"/opt/microsoft/msedge/msedge",
	"/opt/brave.com/brave/brave",
}

type nssDB struct {
	browser, dir    string
	install, create bool
}

// nssDatabases lists the user's NSS databases under home (a real path; never under Root).
func nssDatabases(home string) []nssDB {
	debInstalled := false
	for _, m := range chromeFamilyDebs {
		if exists(sysPath(m)) {
			debInstalled = true
			break
		}
	}
	dbs := []nssDB{{browser: "chrome/chromium (deb)", dir: filepath.Join(home, ".pki", "nssdb"), install: true, create: debInstalled}}
	if snap := filepath.Join(home, "snap", "chromium", "current"); exists(snap) {
		dbs = append(dbs, nssDB{browser: "chromium (snap)", dir: filepath.Join(snap, ".pki", "nssdb"), install: true, create: true})
	}
	for _, pattern := range []string{
		filepath.Join(home, ".mozilla", "firefox", "*", "cert9.db"),
		filepath.Join(home, "snap", "firefox", "common", ".mozilla", "firefox", "*", "cert9.db"),
	} {
		matches, _ := filepath.Glob(pattern)
		sort.Strings(matches)
		for _, m := range matches {
			dbs = append(dbs, nssDB{browser: "firefox profile", dir: filepath.Dir(m)})
		}
	}
	return dbs
}

type wantCA struct {
	sum, nick string
	der       []byte
}

// validOrder keeps the order entries that are CA certificates whose SHA-256 matches; the nickname
// is always the agent's own, computed here.
func validOrder(list []NSSCA) ([]wantCA, []string) {
	var out []wantCA
	var bad []string
	for i, o := range list {
		if i >= nssMaxOrder {
			bad = append(bad, fmt.Sprintf("order holds more than %d CAs; the rest is ignored", nssMaxOrder))
			break
		}
		block, _ := pem.Decode([]byte(o.PEM))
		if block == nil || block.Type != "CERTIFICATE" {
			bad = append(bad, short(o.SHA256)+": no PEM certificate")
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			bad = append(bad, short(o.SHA256)+": "+err.Error())
			continue
		}
		sum := sha256Hex(c.Raw)
		if !strings.EqualFold(strings.TrimSpace(o.SHA256), sum) {
			bad = append(bad, short(o.SHA256)+": the certificate's SHA-256 is "+short(sum))
			continue
		}
		if !c.IsCA || !c.BasicConstraintsValid {
			bad = append(bad, short(sum)+": not a CA certificate")
			continue
		}
		out = append(out, wantCA{sum: sum, nick: nssNickname(sum), der: c.Raw})
	}
	return out, bad
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

type nssCert struct {
	nick    string
	trusted bool // every trust entry listed for the nickname trusts it as a CA for websites ("C")
	sum     string
	cert    *x509.Certificate
}

// parseCertutilList reads "certutil -L" (nickname, then trust attributes "SSL,S/MIME,JAR/XPI").
func parseCertutilList(out []byte) map[string][]string {
	trust := map[string][]string{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, " \t\r")
		i := strings.LastIndexAny(line, " \t")
		if i < 0 {
			continue
		}
		attrs := line[i+1:]
		nick := strings.TrimSpace(line[:i])
		if strings.Count(attrs, ",") != 2 || nick == "" || nick == "Certificate Nickname" {
			continue
		}
		trust[nick] = append(trust[nick], attrs)
	}
	return trust
}

// scanDB lists every certificate in the database with its nickname and TLS trust. Every check is
// by the certificate's bytes, never by its nickname: NSS may file a CA under another nickname.
func scanDB(ctx context.Context, cu Certutil, dir string) ([]nssCert, error) {
	out, err := cu.Run(ctx, "-L", "-d", "sql:"+dir)
	if err != nil {
		return nil, err
	}
	byNick := parseCertutilList(out)
	nicks := make([]string, 0, len(byNick))
	for n := range byNick {
		nicks = append(nicks, n)
	}
	sort.Strings(nicks)
	var certs []nssCert
	for _, nick := range nicks {
		trusted := true
		for _, attrs := range byNick[nick] {
			ssl, _, _ := strings.Cut(attrs, ",")
			if !strings.ContainsRune(ssl, 'C') {
				trusted = false
			}
		}
		pemOut, err := cu.Run(ctx, "-L", "-d", "sql:"+dir, "-n", nick, "-a")
		if err != nil {
			return nil, fmt.Errorf("certutil -L -n %q: %w", nick, err)
		}
		for _, c := range certsIn(pemOut) {
			certs = append(certs, nssCert{nick: nick, trusted: trusted, sum: sha256Hex(c.Raw), cert: c})
		}
	}
	return certs, nil
}

func trustedIn(certs []nssCert, sum string) bool {
	for _, c := range certs {
		if c.sum == sum && c.trusted {
			return true
		}
	}
	return false
}

func heldIn(certs []nssCert, sum string) bool {
	for _, c := range certs {
		if c.sum == sum {
			return true
		}
	}
	return false
}

func addToDB(ctx context.Context, cu Certutil, dir string, ca wantCA) error {
	tmp, err := os.MkdirTemp("", "amastan-nss-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	f := filepath.Join(tmp, "ca.crt")
	if err := os.WriteFile(f, certPEM(ca.der), 0o600); err != nil {
		return err
	}
	// "C,,": a CA trusted to issue website certificates, nothing else (not e-mail, not code).
	_, err = cu.Run(ctx, "-A", "-d", "sql:"+dir, "-n", ca.nick, "-t", "C,,", "-i", f)
	return err
}

// removeFromDB deletes the CA with this SHA-256 only under a nickname that holds exactly that one
// certificate: certutil -D removes by nickname, and must never take a certificate the agent did
// not add with it.
func removeFromDB(ctx context.Context, cu Certutil, dir string, certs []nssCert, sum string, rep *NSSReport) error {
	count := map[string]int{}
	for _, c := range certs {
		count[c.nick]++
	}
	var errs []error
	done := map[string]bool{}
	for _, c := range certs {
		if c.sum != sum || done[c.nick] {
			continue
		}
		done[c.nick] = true
		if count[c.nick] != 1 {
			rep.Left = append(rep.Left, fmt.Sprintf("%s: nickname %q holds %d certificates; the agent's CA %s under it was not removed",
				dir, c.nick, count[c.nick], short(sum)))
			continue
		}
		if _, err := cu.Run(ctx, "-D", "-d", "sql:"+dir, "-n", c.nick); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ApplyNSS makes every Chrome-family NSS database of the user under home trust the ordered CAs,
// takes the removed ones out of every database (Firefox profiles too), reads each database back,
// and lists appliance-named certificates the agent did not add under Left. The helper must accept
// an order only from the agent service (socket peer uid 0); ApplyNSS also refuses anything that is
// not a CA certificate matching its SHA-256, and only ever grants "C,," (websites).
func ApplyNSS(ctx context.Context, cu Certutil, home string, order NSSOrder) NSSReport {
	rep := NSSReport{CheckedAt: nowText()}
	want, invalid := validOrder(order.Trust)
	rep.Invalid = invalid
	ours := map[string]bool{}
	for _, w := range want {
		ours[w.sum] = true
	}
	var remove []string
	for _, r := range order.Remove {
		sum := strings.ToLower(strings.TrimSpace(r.SHA256))
		if !isSHA256Hex(sum) {
			rep.Invalid = append(rep.Invalid, short(r.SHA256)+": not a SHA-256")
			continue
		}
		if ours[sum] || !addUnique(&remove, sum) {
			continue // a CA the order also trusts is kept
		}
		ours[sum] = true
	}
	sort.Strings(remove)

	for _, db := range nssDatabases(home) {
		r := NSSDatabase{Browser: db.browser, Path: db.dir, Install: db.install}
		if !exists(filepath.Join(db.dir, "cert9.db")) {
			if !db.install || !db.create || len(want) == 0 {
				continue // no database, nothing to do: the browser creates it on first run
			}
			if err := os.MkdirAll(db.dir, 0o700); err != nil {
				r.Error = err.Error()
				rep.Databases = append(rep.Databases, r)
				continue
			}
			if _, err := cu.Run(ctx, "-N", "-d", "sql:"+db.dir, "--empty-password"); err != nil {
				r.Error = "create the NSS database: " + err.Error()
				rep.Databases = append(rep.Databases, r)
				continue
			}
			r.Created = true
		}
		certs, err := scanDB(ctx, cu, db.dir)
		if err != nil {
			r.Error = err.Error()
			rep.Databases = append(rep.Databases, r)
			continue
		}
		for _, sum := range remove {
			if !heldIn(certs, sum) {
				continue
			}
			rmErr := removeFromDB(ctx, cu, db.dir, certs, sum, &rep)
			if certs, err = scanDB(ctx, cu, db.dir); err != nil {
				r.Error = err.Error()
				break
			}
			switch {
			case !heldIn(certs, sum):
				r.Removed = append(r.Removed, sum)
			case rmErr != nil:
				setWhy(&r.NotRemoved, sum, rmErr.Error())
			default:
				setWhy(&r.NotRemoved, sum, "still in the database (see left)")
			}
		}
		if r.Error == "" && db.install {
			for _, w := range want {
				if trustedIn(certs, w.sum) {
					r.Trusted = append(r.Trusted, w.sum)
					continue
				}
				if err := addToDB(ctx, cu, db.dir, w); err != nil {
					setWhy(&r.Missing, w.sum, err.Error())
					continue
				}
				if certs, err = scanDB(ctx, cu, db.dir); err != nil {
					r.Error = err.Error()
					break
				}
				if trustedIn(certs, w.sum) {
					r.Trusted = append(r.Trusted, w.sum)
					r.Added = append(r.Added, w.sum)
				} else {
					setWhy(&r.Missing, w.sum, "certutil returned but the database does not trust it for websites")
				}
			}
		}
		for _, c := range certs {
			if !ours[c.sum] && looksLikeAppliance(c.cert) {
				rep.Left = append(rep.Left, fmt.Sprintf("%s: %q %s (sha256 %s): appliance-named, not added by the agent",
					db.dir, c.nick, subjectOf(c.cert), short(c.sum)))
			}
		}
		rep.Databases = append(rep.Databases, r)
	}
	return rep
}

func setWhy(m *map[string]string, k, v string) {
	if *m == nil {
		*m = map[string]string{}
	}
	(*m)[k] = v
}

// CurrentNSSOrder is the order the service sends a session helper: every CA the agent put in the
// machine's stores, and the ones it took out again (from the trust manifest).
func CurrentNSSOrder() (NSSOrder, error) {
	trustMu.Lock()
	defer trustMu.Unlock()
	m, err := loadManifest()
	if err != nil {
		return NSSOrder{}, err
	}
	o := NSSOrder{Trust: []NSSCA{}}
	for _, e := range m.CAs {
		if e.RemovedAt == "" {
			o.Trust = append(o.Trust, NSSCA{SHA256: e.SHA256, Nickname: e.Nickname, PEM: e.PEM})
		} else {
			o.Remove = append(o.Remove, NSSCA{SHA256: e.SHA256, Nickname: e.Nickname})
		}
	}
	return o, nil
}

func nssReportDir() string { return filepath.Join(state.Dir(), "trust-nss") }

type storedNSSReport struct {
	UID        uint32    `json:"uid"`
	ReceivedAt string    `json:"received_at"`
	Report     NSSReport `json:"report"`
}

// RecordNSSReport keeps a session helper's report. The service passes the uid it read from the
// socket (SO_PEERCRED), never one the helper wrote. The report is the user's own word about the
// user's own databases: it can only make ca_ok false or true for that user's browsers, and never
// makes the service add or remove anything.
func RecordNSSReport(uid uint32, rep NSSReport) error {
	if len(rep.Databases) > nssMaxDatabases {
		return fmt.Errorf("NSS report lists %d databases (at most %d)", len(rep.Databases), nssMaxDatabases)
	}
	for _, db := range rep.Databases {
		if len(db.Trusted) > nssMaxOrder || len(db.Missing) > nssMaxOrder || len(db.Removed) > nssMaxOrder {
			return errors.New("NSS report is larger than any order the service sends")
		}
	}
	if len(rep.Left) > 4*nssMaxOrder {
		rep.Left = rep.Left[:4*nssMaxOrder]
	}
	raw, err := json.Marshal(storedNSSReport{UID: uid, ReceivedAt: nowText(), Report: rep})
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return errors.New("NSS report is larger than 1 MiB")
	}
	if err := os.MkdirAll(nssReportDir(), 0o700); err != nil {
		return err
	}
	return state.WriteAtomic(filepath.Join(nssReportDir(), fmt.Sprintf("%d.json", uid)), raw, 0o600)
}

func loadNSSReport(uid uint32) (storedNSSReport, error) {
	var st storedNSSReport
	raw, err := os.ReadFile(filepath.Join(nssReportDir(), fmt.Sprintf("%d.json", uid)))
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	if st.UID != uid {
		return st, errors.New("report filed under another uid")
	}
	return st, nil
}

func storedNSSUIDs() []uint32 {
	names, _ := os.ReadDir(nssReportDir())
	var uids []uint32
	for _, n := range names {
		var uid uint32
		if _, err := fmt.Sscanf(n.Name(), "%d.json", &uid); err == nil && n.Name() == fmt.Sprintf("%d.json", uid) {
			uids = append(uids, uid)
		}
	}
	return uids
}

// nssHolds reports whether every signed-in desktop user's Chrome-family NSS databases trust the CA
// with this SHA-256, from the session helper's recent report. No report, an old one, or no way to
// list the signed-in users: not trusted (a check that cannot verify fails).
func nssHolds(sum string) (bool, string) {
	uids, err := host.Sessions(context.Background())
	if err != nil {
		return false, "Chrome/Chromium NSS not checked: the signed-in users are unknown (" + err.Error() + ")"
	}
	if len(uids) == 0 {
		return true, "no desktop user signed in (Chrome/Chromium NSS is per user)"
	}
	now := host.Now()
	for _, uid := range uids {
		st, err := loadNSSReport(uid)
		if err != nil {
			return false, fmt.Sprintf("Chrome/Chromium NSS of uid %d: no report from the session helper (%v)", uid, err)
		}
		at, err := time.Parse(time.RFC3339, st.ReceivedAt)
		if err != nil || now.Sub(at) > nssReportMaxAge || at.After(now.Add(time.Minute)) {
			return false, fmt.Sprintf("Chrome/Chromium NSS of uid %d: the session helper's last report is older than %s", uid, nssReportMaxAge)
		}
		for _, db := range st.Report.Databases {
			if !db.Install {
				continue
			}
			if db.Error != "" {
				return false, fmt.Sprintf("%s %s of uid %d: %s", db.Browser, db.Path, uid, db.Error)
			}
			if !containsSum(db.Trusted, sum) {
				why := db.Missing[sum]
				if why == "" {
					why = "not in the order the helper ran"
				}
				return false, fmt.Sprintf("%s %s of uid %d does not trust it: %s", db.Browser, db.Path, uid, why)
			}
		}
	}
	return true, fmt.Sprintf("Chrome/Chromium NSS of %d signed-in user(s)", len(uids))
}

func containsSum(list []string, sum string) bool {
	for _, s := range list {
		if strings.EqualFold(s, sum) {
			return true
		}
	}
	return false
}
