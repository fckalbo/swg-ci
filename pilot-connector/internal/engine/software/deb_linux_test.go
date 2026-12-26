//go:build linux

package software

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

// W7-LINUX L6, parity rows 14 (software catalogue) and 17 (update in place), on a faked OS:
//   - the appliance is an httptest TLS server whose leaf comes from the pinned CA (the :8443 role);
//   - dpkg-deb, dpkg-query and systemd-run (which runs apt-get outside the agent's sandbox) are
//     faked, so no test needs root and no package is ever installed.
// The checks are the Windows ones (internal/engine/software/enforcer.go: box-key signature before
// the download and again before the install, F-115 counter, no signed args, sha256), plus what a
// .deb needs: the file is a Debian package of the expected name, and apt-get runs non-interactive.

// ---- fake OS ------------------------------------------------------------------------------------

type fakeOS struct {
	mu       sync.Mutex
	calls    [][]string
	pkg      string // dpkg-deb --field: Package
	version  string // dpkg-deb --field: Version
	aptErr   error  // what systemd-run (apt-get) returns
	afterApt func()
	query    string // dpkg-query for one package: "<status-abbrev>\t<version>\n"
	list     string // dpkg-query for every package
	listErr  error
	sleeps   []time.Duration
}

func (f *fakeOS) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	switch name {
	case "/usr/bin/dpkg-deb":
		return []byte("Package: " + f.pkg + "\nVersion: " + f.version + "\n"), nil
	case "/usr/bin/systemd-run":
		if f.afterApt != nil {
			f.afterApt()
		}
		if f.aptErr != nil {
			return []byte("Job for amastan-agent-install failed"), f.aptErr
		}
		return nil, nil
	case "/usr/bin/dpkg-query":
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(args) > 2 { // one package named
			return []byte(f.query), nil
		}
		return []byte(f.list), f.listErr
	}
	return nil, fmt.Errorf("unexpected tool %s", name)
}

func (f *fakeOS) ran(tool string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, c := range f.calls {
		if c[0] == tool {
			out = append(out, c)
		}
	}
	return out
}

// ---- fake appliance (the pinned :8443 role) -----------------------------------------------------

type appliance struct {
	srv *httptest.Server

	mu          sync.Mutex
	body        []byte
	firstBody   []byte // served (cut) on the first request instead of body, when set
	cutFirst    int    // the first answer stops after this many bytes (connection dropped)
	ignoreRange bool
	status      int // non-zero: every answer is this status
	ranges      []string
	auths       []string
	paths       []string
}

func newAppliance(t *testing.T, leaf *tls.Certificate, body []byte) *appliance {
	t.Helper()
	a := &appliance{body: body}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		n := len(a.ranges)
		a.ranges = append(a.ranges, r.Header.Get("Range"))
		a.auths = append(a.auths, r.Header.Get("Authorization"))
		a.paths = append(a.paths, r.URL.Path)
		body, first, cut, ignore, status := a.body, a.firstBody, a.cutFirst, a.ignoreRange, a.status
		a.mu.Unlock()
		if status != 0 {
			http.Error(w, "package not cached", status)
			return
		}
		if n == 0 && cut > 0 {
			src := body
			if first != nil {
				src = first
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(src)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(src[:cut])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler) // the connection drops mid-download
		}
		if ignore {
			_, _ = w.Write(body)
			return
		}
		http.ServeContent(w, r, "pkg.deb", time.Time{}, bytes.NewReader(body))
	})
	if leaf != nil {
		a.srv = httptest.NewUnstartedServer(h)
		a.srv.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}}
		a.srv.StartTLS()
	} else {
		a.srv = httptest.NewServer(h)
	}
	t.Cleanup(a.srv.Close)
	return a
}

func (a *appliance) requests() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.ranges)
}

// ---- rig ----------------------------------------------------------------------------------------

type rig struct {
	b      pintest.Bundle
	app    *appliance
	client *controlplane.Client
	os     *fakeOS
	e      *DebEnforcer

	mu     sync.Mutex
	phases []string
	maxPct int
}

func debBytes(n int) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	b.WriteString(fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10s`\n", "debian-binary", "1700000000", "0", "0", "100644", "4"))
	b.WriteString("2.0\n")
	for i := 0; b.Len() < n; i++ {
		b.WriteByte(byte(i * 31))
	}
	return b.Bytes()
}

func sumHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// pinnedClient is the agent's live client after the move to the :8443 role: https, verified
// against the pinned CA and nothing else (transport.AnchorPin).
func pinnedClient(t *testing.T, b pintest.Bundle, url string) *controlplane.Client {
	t.Helper()
	caFile := filepath.Join(t.TempDir(), "bundle-ca.crt")
	if err := os.WriteFile(caFile, b.CAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	oldPinned, oldCA, oldNext := transport.AppliancePinned, transport.PinnedCA, transport.NextCA
	transport.AppliancePinned = func() bool { return true }
	transport.PinnedCA = func() (string, bool) { return b.Pin.CASHA256, true }
	transport.NextCA = nil
	t.Cleanup(func() { transport.AppliancePinned, transport.PinnedCA, transport.NextCA = oldPinned, oldCA, oldNext })
	c, err := controlplane.New(url, caFile)
	if err != nil {
		t.Fatal(err)
	}
	if !c.PinnedChannel() {
		t.Fatal("test rig: the client is not on the pinned channel")
	}
	return c
}

func newRig(t *testing.T, body []byte) *rig {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", filepath.Join(t.TempDir(), "amastan-agent"))
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	r := &rig{b: pintest.New(t, "")}
	leaf := r.b.CA.ServerCert(t)
	r.app = newAppliance(t, &leaf, body)
	r.client = pinnedClient(t, r.b, r.app.srv.URL)
	r.os = &fakeOS{pkg: "google-chrome-stable", version: "131.0.6778.85-1", query: "ii \t131.0.6778.85-1\n"}
	r.e = NewDebEnforcer(func() *controlplane.Client { return r.client }, func() (pin.Pin, error) { return r.b.Pin, nil })
	r.e.Host = DebHost{
		Run:   r.os.run,
		Sleep: func(d time.Duration) { r.os.mu.Lock(); r.os.sleeps = append(r.os.sleeps, d); r.os.mu.Unlock() },
		Now:   func() time.Time { return time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC) },
	}
	r.e.OnProgress = func(phase string, pct int, _, _ int64) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if n := len(r.phases); n == 0 || r.phases[n-1] != phase {
			r.phases = append(r.phases, phase)
		}
		if pct > r.maxPct {
			r.maxPct = pct
		}
	}
	return r
}

// entry signs a catalogue row. A Linux catalogue row names a .deb in its signed URL (round 3);
// the agent's own row keeps the appliance's /pilot/packages/amastan-agent/<version>_<arch> form.
// W7 row 14: signed as the appliance signs a Linux row, with the OS-bound form only.
func (r *rig) entry(id, version string, body []byte) domain.SoftwareBrowser {
	url := "/pilot/packages/" + id + "/" + version
	if id != SelfPackage {
		url += ".deb"
	}
	return pintest.SignSoftwareV3(r.b.Key, domain.SoftwareBrowser{
		ID: id, Version: version, URL: url, SHA256: sumHex(body),
		OS: "linux", Format: "deb", Arch: runtime.GOARCH, Counter: 1_800_000_000_000, IssuedAt: "2026-12-18T12:00:00Z",
	})
}

// signLinux signs pkg as the appliance signs a Linux row (W7 row 14): OS-bound form only.
func signLinux(key ed25519.PrivateKey, pkg domain.SoftwareBrowser) domain.SoftwareBrowser {
	pkg.OS, pkg.Format, pkg.Arch = "linux", "deb", runtime.GOARCH
	pkg.Counter, pkg.IssuedAt = 1_800_000_000_000, "2026-12-18T12:00:00Z"
	return pintest.SignSoftwareV3(key, pkg)
}

func refusalCode(t *testing.T, err error) string {
	t.Helper()
	var ref *pin.Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("want a refusal with a code (the ack carries it), got %v", err)
	}
	return ref.Code
}

func joinArgs(c []string) string { return strings.Join(c, " ") }

// ---- row 14: software catalogue -----------------------------------------------------------------

func TestCatalogueDebIsInstalledByAptAfterEveryCheck(t *testing.T) {
	body := debBytes(256 << 10)
	r := newRig(t, body)
	if err := r.e.Install(context.Background(), r.entry("chrome", "131.0.6778.85", body), "tok"); err != nil {
		t.Fatalf("install: %v", err)
	}
	if r.app.auths[0] != "Bearer tok" {
		t.Fatalf("download without the device token: %q", r.app.auths[0])
	}
	if r.app.paths[0] != "/pilot/packages/chrome/131.0.6778.85.deb" {
		t.Fatalf("path %q", r.app.paths[0])
	}
	runs := r.os.ran("/usr/bin/systemd-run")
	if len(runs) != 1 {
		t.Fatalf("want one systemd-run (apt-get outside the agent's sandbox), got %v", r.os.calls)
	}
	cmd := joinArgs(runs[0])
	for _, want := range []string{
		"--unit=amastan-agent-install-chrome", "--wait", "--collect",
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		"/usr/bin/apt-get install -y",
		"Dpkg::Options::=--force-confold",
	} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("systemd-run %q lacks %q", cmd, want)
		}
	}
	if strings.Contains(cmd, "allow-downgrades") || strings.Contains(cmd, "allow-unauthenticated") {
		t.Fatalf("apt-get must not be told to downgrade or skip checks: %q", cmd)
	}
	deb := runs[0][len(runs[0])-1]
	if !filepath.IsAbs(deb) || !strings.HasSuffix(deb, ".deb") || !strings.HasPrefix(deb, state.Dir()) {
		t.Fatalf("apt-get must get the verified file by absolute path in the state dir, got %q", deb)
	}
	// dpkg-deb read the control fields before; dpkg-query proved the package is installed after.
	if len(r.os.ran("/usr/bin/dpkg-deb")) == 0 || len(r.os.ran("/usr/bin/dpkg-query")) == 0 {
		t.Fatalf("missing the package checks: %v", r.os.calls)
	}
	if got := strings.Join(r.phases, ","); got != "download,verify,install,done" {
		t.Fatalf("progress phases %q", got)
	}
	if r.maxPct < 99 {
		t.Fatalf("download progress never reached the end: %d%%", r.maxPct)
	}
	if _, err := os.Stat(deb); !os.IsNotExist(err) {
		t.Fatalf("the installed .deb is left in the state dir: %v", err)
	}
}

func TestAFailedCheckNeverInstalls(t *testing.T) {
	good := debBytes(64 << 10)
	msi := append([]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, good[8:]...)
	cases := []struct {
		name     string
		body     []byte
		entry    func(r *rig) domain.SoftwareBrowser
		pkg      string
		code     string
		download bool // the check comes after the download
	}{
		{"unsigned", good, func(r *rig) domain.SoftwareBrowser {
			e := r.entry("chrome", "1", good)
			e.SignatureV3 = ""
			return e
		}, "google-chrome-stable", "software:chrome:unsigned", false},
		{"signed by another key", good, func(r *rig) domain.SoftwareBrowser {
			other := pintest.New(t, "")
			return signLinux(other.Key, domain.SoftwareBrowser{ID: "chrome", Version: "1", URL: "/pilot/packages/chrome/1.deb", SHA256: sumHex(good)})
		}, "google-chrome-stable", "software:chrome:bad_signature", false},
		{"signed installer args", good, func(r *rig) domain.SoftwareBrowser {
			return signLinux(r.b.Key, domain.SoftwareBrowser{ID: "chrome", Version: "1", URL: "/pilot/packages/chrome/1.deb", SHA256: sumHex(good), Args: []string{"--force-all"}})
		}, "google-chrome-stable", "software:chrome:args_not_supported", false},
		{"not in the Linux catalogue", good, func(r *rig) domain.SoftwareBrowser {
			return r.entry("notepadplusplus", "1", good)
		}, "google-chrome-stable", "software:notepadplusplus:no_deb_for_linux", false},
		{"sha256 mismatch", good, func(r *rig) domain.SoftwareBrowser {
			return r.entry("chrome", "1", debBytes(1000))
		}, "google-chrome-stable", "software:chrome:sha256_mismatch", true},
		{"a signed MSI is not a .deb", msi, func(r *rig) domain.SoftwareBrowser {
			return r.entry("chrome", "1", msi)
		}, "google-chrome-stable", "software:chrome:not_a_deb", true},
		// Round 3 (pack review P2): a row of the appliance's Windows catalogue is refused before
		// the download, with the per-item code, every tick, without fetching it with the token.
		// W7 row 14: it is now refused by the OS binding (signed as the appliance signs a Windows
		// row: v1 + v2 + the windows/msi form); the URL check stays as the second line.
		{"a Windows catalogue row is refused before the download", msi, func(r *rig) domain.SoftwareBrowser {
			w := pintest.SignSoftware(r.b.Key, domain.SoftwareBrowser{ID: "chrome", Version: "131.0.6778.85", URL: "/pilot/packages/chrome/131.0.6778.85", SHA256: sumHex(msi),
				OS: "windows", Format: "msi", Arch: runtime.GOARCH, Counter: 1_800_000_000_000, IssuedAt: "2026-12-18T12:00:00Z"})
			v3 := pintest.SignSoftwareV3(r.b.Key, w)
			w.SignatureV3 = v3.SignatureV3
			return w
		}, "google-chrome-stable", "software:chrome:wrong_os", false},
		{"a signed URL that names no .deb is refused before the download", msi, func(r *rig) domain.SoftwareBrowser {
			return signLinux(r.b.Key, domain.SoftwareBrowser{ID: "firefox", Version: "128.5.0", URL: r.app.srv.URL + "/pilot/packages/firefox/128.5.0", SHA256: sumHex(msi)})
		}, "firefox", "software:firefox:no_deb_for_linux", false},
		{"a .deb of another package", good, func(r *rig) domain.SoftwareBrowser {
			return r.entry("chrome", "1", good)
		}, "evil-tools", "software:chrome:wrong_package", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, tc.body)
			r.os.pkg = tc.pkg
			err := r.e.Install(context.Background(), tc.entry(r), "tok")
			if got := refusalCode(t, err); got != tc.code {
				t.Fatalf("code %q, want %q (%v)", got, tc.code, err)
			}
			if runs := r.os.ran("/usr/bin/systemd-run"); len(runs) != 0 {
				t.Fatalf("a failed check installed: %v", runs)
			}
			if got := r.app.requests() > 0; got != tc.download {
				t.Fatalf("download made=%v, want %v (an entry that fails before the download is never fetched with the token)", got, tc.download)
			}
			left, _ := filepath.Glob(filepath.Join(state.Dir(), "software-packages", "*"))
			if len(left) != 0 {
				t.Fatalf("a refused package is left on disk: %v", left)
			}
		})
	}
}

func TestNeverOverAnUnpinnedChannelOrToAnotherHost(t *testing.T) {
	body := debBytes(4096)

	t.Run("plain HTTP (the :8010 enrolment role)", func(t *testing.T) {
		r := newRig(t, body)
		plain := newAppliance(t, nil, body)
		c, err := controlplane.New(plain.srv.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		r.client = c
		err = r.e.Install(context.Background(), r.entry("chrome", "1", body), "tok")
		if got := refusalCode(t, err); got != "software:chrome:not_pinned_channel" {
			t.Fatalf("code %q (%v)", got, err)
		}
		if plain.requests() != 0 || r.app.requests() != 0 {
			t.Fatal("the device token went out over an unpinned channel")
		}
	})

	t.Run("a signed URL on another host", func(t *testing.T) {
		r := newRig(t, body)
		other := newAppliance(t, nil, body)
		e := signLinux(r.b.Key, domain.SoftwareBrowser{ID: "chrome", Version: "1", URL: other.srv.URL + "/pilot/packages/chrome/1.deb", SHA256: sumHex(body)})
		err := r.e.Install(context.Background(), e, "tok")
		if got := refusalCode(t, err); got != "software:chrome:foreign_url" {
			t.Fatalf("code %q (%v)", got, err)
		}
		if other.requests() != 0 {
			t.Fatal("the device token went to another host")
		}
	})

	t.Run("an absolute URL on the pinned control plane is fine", func(t *testing.T) {
		r := newRig(t, body)
		e := signLinux(r.b.Key, domain.SoftwareBrowser{ID: "chrome", Version: "1", URL: r.app.srv.URL + "/pilot/packages/chrome/1.deb", SHA256: sumHex(body)})
		if err := r.e.Install(context.Background(), e, "tok"); err != nil {
			t.Fatal(err)
		}
	})
}

func TestADroppedDownloadIsResumedWithARangeRequest(t *testing.T) {
	body := debBytes(512 << 10)
	r := newRig(t, body)
	r.app.cutFirst = 200 << 10
	if err := r.e.Install(context.Background(), r.entry("chrome", "1", body), "tok"); err != nil {
		t.Fatalf("install: %v", err)
	}
	if r.app.requests() != 2 {
		t.Fatalf("want 2 requests (cut, then resumed), got %d %v", r.app.requests(), r.app.ranges)
	}
	if r.app.ranges[0] != "" || r.app.ranges[1] != fmt.Sprintf("bytes=%d-", 200<<10) {
		t.Fatalf("Range headers %q: the second request must resume at the bytes already on disk", r.app.ranges)
	}
	if r.app.auths[1] != "Bearer tok" {
		t.Fatal("the resumed request lost the device token")
	}
	if len(r.os.sleeps) != 1 || r.os.sleeps[0] != 2*time.Second {
		t.Fatalf("backoff %v, want the Windows schedule (2 s first)", r.os.sleeps)
	}
	if len(r.os.ran("/usr/bin/systemd-run")) != 1 {
		t.Fatal("the resumed package was not installed")
	}
}

func TestAServerThatIgnoresRangeIsReadFromTheStart(t *testing.T) {
	body := debBytes(300 << 10)
	r := newRig(t, body)
	r.app.cutFirst = 100 << 10
	r.app.ignoreRange = true // answers 200 with the whole file to the Range request
	if err := r.e.Install(context.Background(), r.entry("chrome", "1", body), "tok"); err != nil {
		t.Fatalf("install: %v (a 200 to a Range request must replace the part, not be appended)", err)
	}
}

func TestAResumedFileThatDoesNotHashIsFetchedWhole(t *testing.T) {
	body := debBytes(300 << 10)
	r := newRig(t, body)
	bad := append([]byte(nil), body...)
	for i := 1000; i < 2000; i++ {
		bad[i] ^= 0xFF
	}
	r.app.firstBody = bad // the first, cut, answer carried corrupted bytes
	r.app.cutFirst = 100 << 10
	if err := r.e.Install(context.Background(), r.entry("chrome", "1", body), "tok"); err != nil {
		t.Fatalf("install: %v", err)
	}
	if n := r.app.requests(); n != 3 || r.app.ranges[2] != "" {
		t.Fatalf("want cut, resumed (hash fails), then whole: %d requests %q", n, r.app.ranges)
	}
}

func TestDownloadGivesUpAfterFourAttempts(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	r.app.status = http.StatusServiceUnavailable
	err := r.e.Install(context.Background(), r.entry("chrome", "1", body), "tok")
	if got := refusalCode(t, err); got != "software:chrome:download_failed" {
		t.Fatalf("code %q (%v)", got, err)
	}
	if r.app.requests() != 4 {
		t.Fatalf("attempts %d, want 4 (as Windows)", r.app.requests())
	}
	if fmt.Sprint(r.os.sleeps) != fmt.Sprint([]time.Duration{2 * time.Second, 8 * time.Second, 30 * time.Second}) {
		t.Fatalf("backoff %v", r.os.sleeps)
	}
	if len(r.os.ran("/usr/bin/systemd-run")) != 0 {
		t.Fatal("installed without a package")
	}
}

func TestAptResultIsReportedPerItem(t *testing.T) {
	body := debBytes(4096)

	t.Run("apt-get fails", func(t *testing.T) {
		r := newRig(t, body)
		r.os.aptErr = errors.New("exit status 100")
		r.os.query = ""
		err := r.e.Install(context.Background(), r.entry("chrome", "1", body), "tok")
		if got := refusalCode(t, err); got != "software:chrome:install_failed" {
			t.Fatalf("code %q (%v)", got, err)
		}
		if !strings.Contains(err.Error(), "journalctl -u amastan-agent-install-chrome") {
			t.Fatalf("the error must say where apt's output is: %v", err)
		}
	})

	t.Run("apt-get says yes but dpkg does not have it", func(t *testing.T) {
		r := newRig(t, body)
		r.os.query = "rc \t131.0-1\n"
		err := r.e.Install(context.Background(), r.entry("chrome", "1", body), "tok")
		if got := refusalCode(t, err); got != "software:chrome:not_installed_after_apt" {
			t.Fatalf("code %q (%v)", got, err)
		}
	})
}

func TestInventoryComesFromDpkg(t *testing.T) {
	r := newRig(t, nil)
	r.os.list = strings.Join([]string{
		"google-chrome-stable\tii \t131.0.6778.85-1",
		"firefox\tii \t1:1snap1-0ubuntu5",
		"brave-browser\trc \t1.70.1",
		"amastan-agent\tii \t1.1.0",
		"bash\tii \t5.2-1",
		"",
	}, "\n")
	got, err := r.e.ObserveInstalled(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, b := range got {
		m[b.ID] = b.Version
	}
	want := map[string]string{"chrome": "131.0.6778.85-1", "firefox": "1:1snap1-0ubuntu5"}
	if fmt.Sprint(m) != fmt.Sprint(want) {
		t.Fatalf("inventory %v, want %v (only installed browsers, as on Windows)", m, want)
	}
	r.os.listErr = errors.New("dpkg-query: exit status 2")
	if _, err := r.e.ObserveInstalled(context.Background()); err == nil {
		t.Fatal("a failed dpkg-query must not read as 'nothing installed'")
	}
}

// ---- row 17: update in place --------------------------------------------------------------------

func (r *rig) self(t *testing.T, running string) {
	t.Helper()
	old := RunningVersion
	RunningVersion = func() string { return running }
	t.Cleanup(func() { RunningVersion = old })
	r.os.pkg = "amastan-agent"
}

func TestSelfUpdateInstallsANewerSignedDebOverThePinnedControlPlane(t *testing.T) {
	body := debBytes(128 << 10)
	r := newRig(t, body)
	r.self(t, "1.1.0")
	r.os.version = "1.2.0"
	var during UpdateRecord
	r.os.afterApt = func() {
		rec, ok := LoadUpdateRecord()
		if !ok {
			t.Error("no update record before apt-get ran (the restarted agent could not tell how it went)")
		}
		during = rec
		r.os.query = "ii \t1.2.0\n"
	}
	err := r.e.UpdateSelf(context.Background(), r.entry(SelfPackage, "1.2.0", body), "tok")
	// Still running after apt-get returned: the package's postinst did not restart the service.
	if got := refusalCode(t, err); got != "software:amastan-agent:restart_pending" {
		t.Fatalf("code %q (%v)", got, err)
	}
	if during.From != "1.1.0" || during.To != "1.2.0" || during.Phase != "installing" || during.SHA256 != sumHex(body) {
		t.Fatalf("record during the install: %+v", during)
	}
	runs := r.os.ran("/usr/bin/systemd-run")
	if len(runs) != 1 || !strings.Contains(joinArgs(runs[0]), "--unit=amastan-agent-update") {
		t.Fatalf("want one transient unit amastan-agent-update (it outlives the service's restart): %v", runs)
	}
	if r.app.auths[0] != "Bearer tok" {
		t.Fatal("no device token on the download")
	}
}

func TestSelfUpdateRefusesADowngradeAndDoesNothingForTheSameVersion(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	r.self(t, "1.1.0")
	err := r.e.UpdateSelf(context.Background(), r.entry(SelfPackage, "1.0.9", body), "tok")
	if got := refusalCode(t, err); got != "software:amastan-agent:downgrade" {
		t.Fatalf("code %q (%v)", got, err)
	}
	if fmt.Sprint(r.e.SelfUpdateCodes()) != "[software:amastan-agent:downgrade]" {
		t.Fatalf("codes %v", r.e.SelfUpdateCodes())
	}
	for _, same := range []string{"1.1.0", "1.1.0-lab"} {
		if err := r.e.UpdateSelf(context.Background(), r.entry(SelfPackage, same, body), "tok"); err != nil {
			t.Fatalf("%s: %v", same, err)
		}
	}
	if len(r.e.SelfUpdateCodes()) != 0 {
		t.Fatalf("an agent at the offered version reports %v", r.e.SelfUpdateCodes())
	}
	if r.app.requests() != 0 || len(r.os.ran("/usr/bin/systemd-run")) != 0 {
		t.Fatal("downloaded or installed without a newer version")
	}
	old := RunningVersion
	RunningVersion = func() string { return "dev" }
	defer func() { RunningVersion = old }()
	err = r.e.UpdateSelf(context.Background(), r.entry(SelfPackage, "1.2.0", body), "tok")
	if got := refusalCode(t, err); got != "software:amastan-agent:version_unreadable" {
		t.Fatalf("an unreadable running version must refuse, got %q", got)
	}
}

func TestSelfUpdateOnlyOverThePinnedChannel(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	r.self(t, "1.1.0")
	r.os.version = "1.2.0"
	plain := newAppliance(t, nil, body)
	c, err := controlplane.New(plain.srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	r.client = c
	err = r.e.UpdateSelf(context.Background(), r.entry(SelfPackage, "1.2.0", body), "tok")
	if got := refusalCode(t, err); got != "software:amastan-agent:not_pinned_channel" {
		t.Fatalf("code %q (%v)", got, err)
	}
	if plain.requests() != 0 {
		t.Fatal("fetched an update over plain HTTP")
	}
}

func TestSelfUpdateRefusesADebThatIsNotTheSignedVersion(t *testing.T) {
	body := debBytes(4096)
	for _, tc := range []struct{ pkg, version, code string }{
		{"amastan-agent", "1.1.5", "software:amastan-agent:version_mismatch"},
		{"amastan-agent-evil", "1.2.0", "software:amastan-agent:wrong_package"},
	} {
		r := newRig(t, body)
		r.self(t, "1.1.0")
		r.os.pkg, r.os.version = tc.pkg, tc.version
		err := r.e.UpdateSelf(context.Background(), r.entry(SelfPackage, "1.2.0", body), "tok")
		if got := refusalCode(t, err); got != tc.code {
			t.Fatalf("code %q, want %q (%v)", got, tc.code, err)
		}
		if len(r.os.ran("/usr/bin/systemd-run")) != 0 {
			t.Fatal("installed a .deb that is not the signed version")
		}
		if _, ok := LoadUpdateRecord(); ok {
			t.Fatal("an update that never started left a record")
		}
	}
}

func TestAFailedSelfUpdateLeavesTheOldVersionRunningAndSaysSo(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	r.self(t, "1.1.0")
	r.os.version = "1.2.0"
	r.os.aptErr = errors.New("exit status 100")
	r.os.query = "ii \t1.1.0\n"
	entry := r.entry(SelfPackage, "1.2.0", body)
	err := r.e.UpdateSelf(context.Background(), entry, "tok")
	if got := refusalCode(t, err); got != "software:amastan-agent:update_failed" {
		t.Fatalf("code %q (%v)", got, err)
	}
	if !strings.Contains(err.Error(), "1.1.0 is still running") {
		t.Fatalf("the error must say the old version still runs: %v", err)
	}
	rec, ok := LoadUpdateRecord()
	if !ok || rec.Phase != "failed" || rec.From != "1.1.0" || rec.To != "1.2.0" {
		t.Fatalf("record %+v %v", rec, ok)
	}
	if fi, err := os.Stat(filepath.Join(state.Dir(), UpdateRecordFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("update record mode: %v %v", fi, err)
	}
	if fmt.Sprint(r.e.SelfUpdateCodes()) != "[software:amastan-agent:update_failed]" {
		t.Fatalf("codes %v", r.e.SelfUpdateCodes())
	}
	// The same package is not retried in a loop by this process; it keeps saying it failed.
	reqs := r.app.requests()
	err = r.e.UpdateSelf(context.Background(), entry, "tok")
	if got := refusalCode(t, err); got != "software:amastan-agent:update_failed" {
		t.Fatalf("second tick: %q", got)
	}
	if r.app.requests() != reqs || len(r.os.ran("/usr/bin/systemd-run")) != 1 {
		t.Fatal("a failed update is retried on every tick")
	}
}

func TestThePendingUpdateIsSettledAtTheNextStart(t *testing.T) {
	write := func(t *testing.T) {
		t.Helper()
		raw, _ := json.Marshal(UpdateRecord{From: "1.1.0", To: "1.2.0", SHA256: "ab", Phase: "installing"})
		if err := os.WriteFile(filepath.Join(state.Dir(), UpdateRecordFile), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("the new version runs", func(t *testing.T) {
		r := newRig(t, nil)
		r.self(t, "1.2.0")
		write(t)
		rec := r.e.CheckPendingUpdate()
		if rec.Phase != "updated" || len(r.e.SelfUpdateCodes()) != 0 {
			t.Fatalf("record %+v codes %v", rec, r.e.SelfUpdateCodes())
		}
		if got, _ := LoadUpdateRecord(); got.Phase != "updated" {
			t.Fatalf("stored record %+v", got)
		}
	})

	t.Run("the old version still runs", func(t *testing.T) {
		r := newRig(t, nil)
		r.self(t, "1.1.0")
		write(t)
		rec := r.e.CheckPendingUpdate()
		if rec.Phase != "failed" || !strings.Contains(rec.Detail, "1.1.0 is still running") {
			t.Fatalf("record %+v", rec)
		}
		if fmt.Sprint(r.e.SelfUpdateCodes()) != "[software:amastan-agent:update_failed]" {
			t.Fatalf("codes %v", r.e.SelfUpdateCodes())
		}
	})

	t.Run("no record", func(t *testing.T) {
		r := newRig(t, nil)
		r.self(t, "1.1.0")
		if rec := r.e.CheckPendingUpdate(); rec.Phase != "" {
			t.Fatalf("record %+v", rec)
		}
	})
}

func TestSelfUpdateTickFollowsDesiredState(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	r.self(t, "1.1.0")
	token := func(context.Context) (string, error) { return "tok", nil }

	// The row for this agent comes in software.available (Windows never installs from it).
	d := domain.DesiredState{Software: domain.SoftwarePolicy{Available: []domain.SoftwareBrowser{r.entry(SelfPackage, "1.0.0", body)}}}
	r.e.SelfUpdateTick(context.Background(), d, token)
	if fmt.Sprint(r.e.SelfUpdateCodes()) != "[software:amastan-agent:downgrade]" {
		t.Fatalf("codes %v", r.e.SelfUpdateCodes())
	}
	// No row any more: nothing to report.
	r.e.SelfUpdateTick(context.Background(), domain.DesiredState{}, token)
	if len(r.e.SelfUpdateCodes()) != 0 {
		t.Fatalf("codes %v after the row went away", r.e.SelfUpdateCodes())
	}
	if _, ok := FindSelfUpdate(domain.DesiredState{Software: domain.SoftwarePolicy{Browsers: []domain.SoftwareBrowser{{ID: "Amastan-Agent"}}}}); !ok {
		t.Fatal("the row is also found in software.browsers")
	}
}
