//go:build linux

package linuxpolicy_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 item 1: the machine-wide direct proxy goes to the data address and port the desired
// state names, in every place a Linux desktop reads one; each tick reads every place back, one
// apply repairs drift, and the proxy is "in place" only when every place reads back right.

// gw is a documentation address (RFC 5737), never a lab address.
const gw = "192.0.2.79"

var ctx = context.Background()

func directPolicy() domain.NetworkPolicy {
	return domain.NetworkPolicy{
		ProxyMode: "direct", GatewayHost: gw, HTTPPort: 80, HTTPSPort: 443,
		Bypass: []string{"intranet.example", "*.corp.example", "10.*", "localhost", "127.0.0.1", "<local>",
			"192.0.2.78", gw},
		LockUserChanges: true,
	}
}

const (
	pProfile   = "/etc/dconf/profile/user"
	pKeyfile   = "/etc/dconf/db/amastan.d/00-amastan-proxy"
	pLocks     = "/etc/dconf/db/amastan.d/locks/00-amastan-proxy"
	pDconfDB   = "/etc/dconf/db/amastan"
	pEnv       = "/etc/environment"
	pApt       = "/etc/apt/apt.conf.d/99zz-amastan-proxy"
	pChrome    = "/etc/opt/chrome/policies/managed/amastan.json"
	pFirefox   = "/etc/firefox/policies/policies.json"
	foreignEnv = `PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"` + "\n"
)

// desktop makes the fake root look like a stock Ubuntu / Debian GNOME desktop.
func desktop(t *testing.T, root string) {
	t.Helper()
	lt.WriteFile(t, root, pEnv, foreignEnv)
	lt.WriteFile(t, root, "/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\n")
	if err := os.MkdirAll(filepath.Join(root, "etc/dconf/db"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, root, path string) map[string]any {
	t.Helper()
	raw := lt.ReadFile(t, root, path)
	if raw == "" {
		t.Fatalf("%s: missing", path)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, raw)
	}
	return doc
}

func firefoxPolicies(t *testing.T, root, path string) map[string]any {
	t.Helper()
	p, ok := readJSON(t, root, path)["policies"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no policies object", path)
	}
	return p
}

func mustContain(t *testing.T, what, text string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(text, s) {
			t.Errorf("%s: missing %q in:\n%s", what, s, text)
		}
	}
}

func mustNotContain(t *testing.T, what, text string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if strings.Contains(text, s) {
			t.Errorf("%s: must not contain %q:\n%s", what, s, text)
		}
	}
}

func inPlace(t *testing.T, h *linuxpolicy.Host) {
	t.Helper()
	if ok, why := h.ProxyInPlace(ctx); !ok {
		t.Fatalf("proxy must read back in place: %v", why)
	}
}

func notInPlace(t *testing.T, h *linuxpolicy.Host) []string {
	t.Helper()
	ok, why := h.ProxyInPlace(ctx)
	if ok {
		t.Fatal("proxy must not read back in place")
	}
	return why
}

func TestProxyApplySetsEverySourceToTheDesiredGateway(t *testing.T) {
	h, r := lt.New(t)
	desktop(t, h.Root)
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}

	// GNOME: our own system database, listed right after the user database, with locks.
	profile := lt.ReadFile(t, h.Root, pProfile)
	if !strings.HasPrefix(profile, "user-db:user\nsystem-db:amastan\n") {
		t.Errorf("dconf profile must list user-db:user then system-db:amastan, got:\n%s", profile)
	}
	key := lt.ReadFile(t, h.Root, pKeyfile)
	mustContain(t, "dconf keyfile", key,
		"[org/gnome/system/proxy]", "mode='manual'",
		"[org/gnome/system/proxy/http]", "host='192.0.2.79'", "port=80",
		"[org/gnome/system/proxy/https]",
		"'*.corp.example'", "'10.0.0.0/8'", "'localhost'", "'127.0.0.0/8'", "'::1'")
	mustNotContain(t, "dconf keyfile", key, "<local>")
	mustContain(t, "dconf locks", lt.ReadFile(t, h.Root, pLocks),
		"/org/gnome/system/proxy/mode", "/org/gnome/system/proxy/ignore-hosts",
		"/org/gnome/system/proxy/http/host", "/org/gnome/system/proxy/http/port",
		"/org/gnome/system/proxy/https/host", "/org/gnome/system/proxy/https/port")
	if n := len(r.CallsTo("dconf update")); n != 1 {
		t.Errorf("dconf update must run once after the keyfiles change, ran %d times", n)
	}
	if lt.ReadFile(t, h.Root, pDconfDB) == "" {
		t.Error("the compiled dconf database is missing")
	}

	// /etc/environment: the foreign line kept as it was, our block after it.
	env := lt.ReadFile(t, h.Root, pEnv)
	if !strings.HasPrefix(env, foreignEnv) {
		t.Errorf("/etc/environment: the foreign PATH line must stay first and unchanged:\n%s", env)
	}
	mustContain(t, "/etc/environment", env,
		`http_proxy="http://192.0.2.79:80"`, `https_proxy="http://192.0.2.79:80"`,
		`HTTP_PROXY="http://192.0.2.79:80"`, `HTTPS_PROXY="http://192.0.2.79:80"`,
		"no_proxy=", "NO_PROXY=", ".corp.example", "10.0.0.0/8", "intranet.example", "::1")
	mustNotContain(t, "/etc/environment", env, "<local>", "*.corp")

	// apt.
	mustContain(t, "apt", lt.ReadFile(t, h.Root, pApt),
		`Acquire::http::Proxy "http://192.0.2.79:80/";`, `Acquire::https::Proxy "http://192.0.2.79:80/";`,
		`Acquire::http::Proxy::intranet.example "DIRECT";`)

	// Chrome: the proxy, locked by policy.
	want := map[string]any{
		"ProxyMode":       "fixed_servers",
		"ProxyServer":     "192.0.2.79:80",
		"ProxyBypassList": "intranet.example;*.corp.example;10.*;localhost;127.0.0.1;<local>;192.0.2.78;192.0.2.79",
	}
	if got := readJSON(t, h.Root, pChrome)["ProxySettings"]; !reflect.DeepEqual(got, want) {
		t.Errorf("Chrome ProxySettings = %#v, want %#v", got, want)
	}

	// Firefox: the proxy, locked.
	fx, _ := firefoxPolicies(t, h.Root, pFirefox)["Proxy"].(map[string]any)
	if fx["Mode"] != "manual" || fx["Locked"] != true || fx["HTTPProxy"] != "192.0.2.79:80" ||
		fx["UseHTTPProxyForAllProtocols"] != true {
		t.Errorf("Firefox Proxy policy = %#v", fx)
	}
	mustContain(t, "Firefox Passthrough", fx["Passthrough"].(string), ".corp.example", "10.0.0.0/8", "<local>")

	inPlace(t, h)
}

func TestProxyAddressComesFromDesiredStateOnly(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	pol := directPolicy()
	pol.GatewayHost, pol.HTTPPort, pol.Bypass = "198.51.100.7", 3128, nil
	if err := h.ApplyProxy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		pKeyfile: "host='198.51.100.7'",
		pEnv:     `http_proxy="http://198.51.100.7:3128"`,
		pApt:     `"http://198.51.100.7:3128/"`,
		pChrome:  `"198.51.100.7:3128"`,
		pFirefox: `"198.51.100.7:3128"`,
	} {
		got := lt.ReadFile(t, h.Root, path)
		mustContain(t, path, got, want)
		mustNotContain(t, path, got, "192.168.122.", gw)
	}
	mustContain(t, "dconf keyfile", lt.ReadFile(t, h.Root, pKeyfile), "port=3128")
	inPlace(t, h)
}

func TestProxyNeverAppliedIsNotInPlace(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	notInPlace(t, h)
}

// Drift: each edit a user with sudo (or a tool) could make is seen on the next read-back, and one
// apply puts it right.
func TestProxyDriftIsSeenAndOneApplyRepairsIt(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	for name, mutate := range map[string]func(t *testing.T, root string){
		"dconf value edited": func(t *testing.T, root string) {
			lt.WriteFile(t, root, pKeyfile, strings.ReplaceAll(lt.ReadFile(t, root, pKeyfile), gw, "203.0.113.1"))
		},
		"dconf lock removed": func(t *testing.T, root string) { _ = os.Remove(filepath.Join(root, pLocks)) },
		"dconf profile line removed": func(t *testing.T, root string) {
			lt.WriteFile(t, root, pProfile, "user-db:user\n")
		},
		"dconf database older than its keyfiles": func(t *testing.T, root string) {
			_ = os.Chtimes(filepath.Join(root, pDconfDB), past, past)
		},
		"environment overridden by a later line": func(t *testing.T, root string) {
			lt.WriteFile(t, root, pEnv, lt.ReadFile(t, root, pEnv)+`http_proxy="http://203.0.113.1:3128"`+"\n")
		},
		"environment block removed": func(t *testing.T, root string) { lt.WriteFile(t, root, pEnv, foreignEnv) },
		"apt file removed":          func(t *testing.T, root string) { _ = os.Remove(filepath.Join(root, pApt)) },
		"chrome policy removed":     func(t *testing.T, root string) { _ = os.Remove(filepath.Join(root, pChrome)) },
		"firefox proxy unlocked": func(t *testing.T, root string) {
			lt.WriteFile(t, root, pFirefox, strings.Replace(lt.ReadFile(t, root, pFirefox), `"Locked": true`, `"Locked": false`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := lt.New(t)
			desktop(t, h.Root)
			if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
				t.Fatal(err)
			}
			inPlace(t, h)
			mutate(t, h.Root)
			notInPlace(t, h)
			if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
				t.Fatal(err)
			}
			inPlace(t, h)
		})
	}
}

// A setting the agent does not own that overrides ours is reported, never hidden and never removed.
func TestProxyForeignOverrideIsReportedAndKept(t *testing.T) {
	for name, c := range map[string]struct{ path, content string }{
		"later apt file": {"/etc/apt/apt.conf.d/99zzz-site-proxy",
			`Acquire::http::Proxy "http://203.0.113.1:3128/";` + "\n"},
		"other Chrome managed policy": {"/etc/opt/chrome/policies/managed/site.json",
			`{"ProxySettings": {"ProxyMode": "direct"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := lt.New(t)
			desktop(t, h.Root)
			lt.WriteFile(t, h.Root, c.path, c.content)
			if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
				t.Fatal(err)
			}
			why := notInPlace(t, h)
			if !strings.Contains(strings.Join(why, " "), filepath.Base(c.path)) {
				t.Errorf("the reason must name the foreign file %s: %v", c.path, why)
			}
			if got := lt.ReadFile(t, h.Root, c.path); got != c.content {
				t.Errorf("foreign file changed:\n%s", got)
			}
		})
	}
}

func TestProxyWriterFailureKeepsProxyNotInPlace(t *testing.T) {
	t.Run("apt file cannot be written", func(t *testing.T) {
		h, _ := lt.New(t)
		desktop(t, h.Root)
		// A folder where the apt file goes: the rename onto it fails, whoever runs the test.
		lt.WriteFile(t, h.Root, pApt+"/keep", "x")
		err := h.ApplyProxy(ctx, directPolicy())
		if err == nil || !strings.Contains(err.Error(), "99zz-amastan-proxy") {
			t.Fatalf("the failing writer must be named in the error, got %v", err)
		}
		notInPlace(t, h)
		// The other places are still set: as much of the PC as possible is protected.
		mustContain(t, "/etc/environment", lt.ReadFile(t, h.Root, pEnv), `http_proxy="http://192.0.2.79:80"`)
	})
	t.Run("dconf update fails", func(t *testing.T) {
		h, r := lt.New(t)
		desktop(t, h.Root)
		r.Fail["dconf update"] = errors.New("dconf: cannot open database")
		if err := h.ApplyProxy(ctx, directPolicy()); err == nil {
			t.Fatal("a failed dconf update must fail the apply")
		}
		notInPlace(t, h)
		// The writers after the failed one still ran.
		mustContain(t, "/etc/environment", lt.ReadFile(t, h.Root, pEnv), `http_proxy="http://192.0.2.79:80"`)
		mustContain(t, "apt", lt.ReadFile(t, h.Root, pApt), `"http://192.0.2.79:80/"`)
		mustContain(t, "chrome", lt.ReadFile(t, h.Root, pChrome), `"192.0.2.79:80"`)
		mustContain(t, "firefox", lt.ReadFile(t, h.Root, pFirefox), `"192.0.2.79:80"`)
	})
}

// GNOME keeps its proxy in dconf: on a GNOME desktop without the dconf tool the GNOME proxy can be
// neither set nor read back, so the proxy is not in place and the missing tool is named. A PC
// without GNOME needs no dconf.
func TestProxyGNOMEWithoutDconfIsNotInPlace(t *testing.T) {
	h, r := lt.New(t)
	desktop(t, h.Root)
	lt.WriteFile(t, h.Root, "/usr/bin/gnome-shell", "")
	r.Missing["dconf"] = true
	err := h.ApplyProxy(ctx, directPolicy())
	if err == nil || !strings.Contains(err.Error(), "dconf") {
		t.Fatalf("the missing dconf tool must be named, got %v", err)
	}
	mustContain(t, "reason", strings.Join(notInPlace(t, h), " "), "dconf")
	mustContain(t, "/etc/environment", lt.ReadFile(t, h.Root, pEnv), `http_proxy="http://192.0.2.79:80"`)

	h2, r2 := lt.New(t)
	desktop(t, h2.Root)
	r2.Missing["dconf"] = true
	if err := h2.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	inPlace(t, h2)
}

// The appliance can move the data address (Isolated / Linked). Observe has no desired state, so the
// move is seen from the last report the appliance accepted (runtime-status.json), one tick later.
func TestProxyFollowsAGatewayMoveSeenInTheLastReport(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	applied := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	h.Now = func() time.Time { return applied }
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	report := func(gateway string, at time.Time) {
		raw, _ := json.Marshal(map[string]any{
			"last_heartbeat": at.Format(time.RFC3339), "proxy_mode": "direct",
			"gateway_host": gateway, "http_port": 80,
		})
		lt.WriteFile(t, h.StateDir, "runtime-status.json", string(raw))
	}
	report("198.51.100.7", applied.Add(-time.Minute)) // older than the apply: a report that failed
	inPlace(t, h)
	report("198.51.100.7", applied.Add(time.Minute))
	why := notInPlace(t, h)
	mustContain(t, "reason", strings.Join(why, " "), "198.51.100.7")
}

func TestProxyKeepsForeignSettings(t *testing.T) {
	h, _ := lt.New(t)
	foreign := foreignEnv + `http_proxy="http://203.0.113.9:3128"` + "\nLANG=fr_FR.UTF-8\n"
	lt.WriteFile(t, h.Root, pEnv, foreign)
	lt.WriteFile(t, h.Root, pProfile, "user-db:user\nsystem-db:local\n")
	lt.WriteFile(t, h.Root, pFirefox, `{"policies": {"DisableTelemetry": true, "Certificates": {"Install": ["/etc/ssl/site.crt"]}}}`)
	site := `{"HomepageLocation": "https://intranet.example"}`
	lt.WriteFile(t, h.Root, "/etc/opt/chrome/policies/managed/site.json", site)
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if env := lt.ReadFile(t, h.Root, pEnv); !strings.HasPrefix(env, foreign) {
		t.Errorf("foreign /etc/environment lines must stay first and unchanged:\n%s", env)
	}
	if p := lt.ReadFile(t, h.Root, pProfile); p != "user-db:user\nsystem-db:amastan\nsystem-db:local\n" {
		t.Errorf("dconf profile: ours goes before the foreign database, which stays:\n%s", p)
	}
	fx := firefoxPolicies(t, h.Root, pFirefox)
	if fx["DisableTelemetry"] != true || fx["Certificates"] == nil {
		t.Errorf("foreign Firefox policies must stay: %#v", fx)
	}
	if got := lt.ReadFile(t, h.Root, "/etc/opt/chrome/policies/managed/site.json"); got != site {
		t.Errorf("foreign Chrome policy file changed: %s", got)
	}
	// The foreign http_proxy line comes before our block, so ours is the one in force.
	inPlace(t, h)
}

func TestProxyRefusesUnsafeInput(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	before := lt.Snapshot(t, h.Root)
	pol := directPolicy()
	pol.GatewayHost = gw + "\nLD_PRELOAD=/tmp/x.so"
	if err := h.ApplyProxy(ctx, pol); err == nil {
		t.Fatal("a gateway that is not a host name or address must be refused")
	}
	if after := lt.Snapshot(t, h.Root); !reflect.DeepEqual(before, after) {
		t.Fatal("nothing may be written for a refused gateway")
	}
	pol = directPolicy()
	pol.Bypass = append(pol.Bypass, "evil\"\nLD_PRELOAD=/tmp/x.so", "a'b")
	if err := h.ApplyProxy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pEnv, pKeyfile, pApt, pChrome, pFirefox} {
		mustNotContain(t, p, lt.ReadFile(t, h.Root, p), "LD_PRELOAD", "a'b")
	}
	inPlace(t, h)
}

// snapd reads /etc/environment when it starts; the agent restarts it only when the block changed.
func TestProxySnapdRestartedOnlyWhenTheEnvironmentChanges(t *testing.T) {
	h, r := lt.New(t)
	desktop(t, h.Root)
	restarts := func() int { return len(r.CallsTo("systemctl try-restart snapd.service")) }
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if restarts() != 1 {
		t.Fatalf("snapd restarts after the first apply = %d, want 1", restarts())
	}
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if restarts() != 1 {
		t.Fatalf("an unchanged block must not restart snapd (restarts=%d)", restarts())
	}
	pol := directPolicy()
	pol.GatewayHost = "198.51.100.7"
	if err := h.ApplyProxy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	if restarts() != 2 {
		t.Fatalf("a changed block must restart snapd once more (restarts=%d)", restarts())
	}

	h2, r2 := lt.New(t)
	desktop(t, h2.Root)
	r2.Missing["snap"] = true
	if err := h2.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if n := len(r2.CallsTo("systemctl")); n != 0 {
		t.Fatalf("no snap: nothing to restart, got %d systemctl calls", n)
	}
}

// Without the lock (Windows: no IE proxy lock), users may change it: no dconf locks, no Chrome
// policy (Chrome follows the GNOME setting), Firefox proxy not locked.
func TestProxyWithoutLockLeavesUsersFreeLikeWindows(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	pol := directPolicy()
	pol.LockUserChanges = false
	if err := h.ApplyProxy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	if lt.ReadFile(t, h.Root, pLocks) != "" {
		t.Error("no lock asked: no dconf locks")
	}
	if c := lt.ReadFile(t, h.Root, pChrome); strings.Contains(c, "ProxySettings") {
		t.Errorf("no lock asked: no Chrome proxy policy, got %s", c)
	}
	fx, _ := firefoxPolicies(t, h.Root, pFirefox)["Proxy"].(map[string]any)
	if fx["Locked"] != false {
		t.Errorf("no lock asked: Firefox proxy must not be locked: %#v", fx)
	}
	inPlace(t, h)
}

// The PC's own system: the agent refuses to change machine policy unless it runs as root, before
// it writes anything.
func TestSystemHostRefusesWithoutRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as root")
	}
	h := linuxpolicy.System()
	h.StateDir = t.TempDir()
	for name, apply := range map[string]func() error{
		"proxy":    func() error { return h.ApplyProxy(ctx, directPolicy()) },
		"browser":  func() error { return h.ApplyBrowser(ctx, sidecarCatalog()) },
		"firewall": func() error { return h.ApplyFirewall(ctx, firewallOrder()) },
	} {
		if err := apply(); err == nil || !strings.Contains(err.Error(), "root") {
			t.Errorf("%s: want a refusal that names root, got %v", name, err)
		}
	}
}
