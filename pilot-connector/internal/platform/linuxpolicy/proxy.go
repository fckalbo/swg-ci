//go:build linux

package linuxpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// The places a Linux desktop reads the proxy from, besides the browser policy files.
const (
	envPath      = "/etc/environment"
	dconfProfile = "/etc/dconf/profile/user"
	dconfDBLine  = "system-db:amastan"
	dconfKeyfile = "/etc/dconf/db/amastan.d/00-amastan-proxy"
	dconfLocks   = "/etc/dconf/db/amastan.d/locks/00-amastan-proxy"
	dconfDB      = "/etc/dconf/db/amastan"
	aptDir       = "/etc/apt/apt.conf.d"
	// aptFile sorts after the usual names, so its proxy is the one apt uses; a foreign file that
	// sorts later still wins, and the read-back says so.
	aptFile = aptDir + "/99zz-amastan-proxy"

	envBegin = "# BEGIN amastan-agent proxy (managed by the agent, removed on uninstall)"
	envEnd   = "# END amastan-agent proxy"

	// gnomeShell marks a GNOME desktop, whose proxy lives in dconf.
	gnomeShell = "/usr/bin/gnome-shell"
)

// errNoDconf: GNOME's proxy can be neither set nor read back without the dconf tool, so the proxy
// is not in place (a PC without GNOME needs no dconf).
var errNoDconf = errors.New("GNOME is installed but the dconf tool is not (package dconf-cli): the GNOME proxy cannot be set or read back")

// proxyKeys are the /etc/environment names the agent sets (programs read either case).
var proxyKeys = []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "no_proxy", "NO_PROXY"}

// proxySpec is the direct proxy the agent sets, from the desired state's network section, and the
// ledger's record of it ("applied.network"): what every place is read back against.
type proxySpec struct {
	Gateway   string   `json:"gateway_host"`
	Port      int      `json:"http_port"`
	Bypass    []string `json:"bypass,omitempty"`
	Lock      bool     `json:"lock_user_changes"`
	AppliedAt string   `json:"applied_at"`
}

func (s proxySpec) hostPort() string { return net.JoinHostPort(s.Gateway, strconv.Itoa(s.Port)) }
func (s proxySpec) url() string      { return "http://" + s.hostPort() }

var (
	hostName    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?$`)
	bypassEntry = regexp.MustCompile(`^[A-Za-z0-9*._:/-]+$`)
)

// specFrom takes the gateway, port and bypass list from the desired state; nothing is hard-coded.
// The gateway must be an address or a host name, so no value can carry text into a file; a bypass
// entry that is neither a name, an address, a range nor "<local>" is dropped and logged.
func specFrom(netpol domain.NetworkPolicy) (proxySpec, error) {
	gw := strings.TrimSpace(netpol.GatewayHost)
	if gw == "" || netpol.HTTPPort <= 0 || netpol.HTTPPort > 65535 {
		return proxySpec{}, errors.New("gateway_host and http_port required for direct proxy")
	}
	if net.ParseIP(gw) == nil && !hostName.MatchString(gw) {
		return proxySpec{}, fmt.Errorf("gateway_host %q is not an address or a host name", gw)
	}
	s := proxySpec{Gateway: gw, Port: netpol.HTTPPort, Lock: netpol.LockUserChanges}
	seen := map[string]bool{}
	for _, b := range netpol.Bypass {
		b = strings.TrimSpace(b)
		if b == "" || seen[strings.ToLower(b)] {
			continue
		}
		if b != "<local>" && !bypassEntry.MatchString(b) {
			log.Printf("swg-agent proxy: bypass entry %q dropped: not a host name, address or range", b)
			continue
		}
		seen[strings.ToLower(b)] = true
		s.Bypass = append(s.Bypass, b)
	}
	return s, nil
}

// cidrOf turns a Windows-style address wildcard ("10.*", "192.168.*") into a range; ok is false
// for anything else.
func cidrOf(b string) (string, bool) {
	if !strings.HasSuffix(b, ".*") {
		return "", false
	}
	parts := strings.Split(strings.TrimSuffix(b, ".*"), ".")
	if len(parts) < 1 || len(parts) > 3 {
		return "", false
	}
	octets := []string{"0", "0", "0", "0"}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return "", false
		}
		octets[i] = strconv.Itoa(n)
	}
	return strings.Join(octets, ".") + "/" + strconv.Itoa(8*len(parts)), true
}

func appendMissing(list []string, extra ...string) []string {
	for _, e := range extra {
		found := false
		for _, l := range list {
			if strings.EqualFold(l, e) {
				found = true
				break
			}
		}
		if !found {
			list = append(list, e)
		}
	}
	return list
}

// gnomeIgnoreHosts: GNOME takes names, "*.domain", addresses and ranges, not "<local>". Loopback
// is always left out of the proxy.
func gnomeIgnoreHosts(bypass []string) []string {
	var out []string
	for _, b := range bypass {
		if b == "<local>" {
			continue
		}
		if c, ok := cidrOf(b); ok {
			b = c
		}
		out = append(out, b)
	}
	return appendMissing(out, "localhost", "127.0.0.0/8", "::1")
}

// noProxy: programs take names, ".domain" suffixes, addresses and ranges, not "*." or "<local>".
func noProxy(bypass []string) string {
	var out []string
	for _, b := range bypass {
		switch {
		case b == "<local>":
			continue
		case strings.HasPrefix(b, "*."):
			b = b[1:]
		default:
			if c, ok := cidrOf(b); ok {
				b = c
			}
		}
		out = append(out, b)
	}
	return strings.Join(appendMissing(out, "localhost", "127.0.0.1", "::1"), ",")
}

// chromeBypass is the Windows ProxyOverride list as Chrome takes it ("<local>", "*.x", "10.*").
func chromeBypass(bypass []string) string { return strings.Join(bypass, ";") }

// firefoxPassthrough: Firefox takes "<local>", ".domain" and ranges.
func firefoxPassthrough(bypass []string) string {
	var out []string
	for _, b := range bypass {
		if strings.HasPrefix(b, "*.") {
			b = b[1:]
		} else if c, ok := cidrOf(b); ok {
			b = c
		}
		out = append(out, b)
	}
	return strings.Join(out, ", ")
}

// aptDirectHosts are the exact names and addresses of the bypass list (apt has no wildcards).
func aptDirectHosts(bypass []string) []string {
	var out []string
	for _, b := range bypass {
		if b == "<local>" || strings.ContainsAny(b, "*/") {
			continue
		}
		out = append(out, b)
	}
	return out
}

func gvariantStrings(list []string) string {
	q := make([]string, len(list))
	for i, s := range list {
		q[i] = "'" + s + "'"
	}
	return "[" + strings.Join(q, ", ") + "]"
}

func dconfKeyfileText(s proxySpec) string {
	host := strings.Trim(s.Gateway, "[]")
	return "# Managed by amastan-agent: the direct proxy from the appliance. Removed on uninstall.\n" +
		"[org/gnome/system/proxy]\n" +
		"mode='manual'\n" +
		"ignore-hosts=" + gvariantStrings(gnomeIgnoreHosts(s.Bypass)) + "\n\n" +
		"[org/gnome/system/proxy/http]\n" +
		"host='" + host + "'\n" +
		"port=" + strconv.Itoa(s.Port) + "\n\n" +
		"[org/gnome/system/proxy/https]\n" +
		"host='" + host + "'\n" +
		"port=" + strconv.Itoa(s.Port) + "\n"
}

const dconfLocksText = "# Managed by amastan-agent: users cannot change the proxy (lock_user_changes).\n" +
	"/org/gnome/system/proxy/mode\n" +
	"/org/gnome/system/proxy/ignore-hosts\n" +
	"/org/gnome/system/proxy/http/host\n" +
	"/org/gnome/system/proxy/http/port\n" +
	"/org/gnome/system/proxy/https/host\n" +
	"/org/gnome/system/proxy/https/port\n"

func envBlock(s proxySpec) string {
	np := noProxy(s.Bypass)
	values := map[string]string{
		"http_proxy": s.url(), "https_proxy": s.url(), "HTTP_PROXY": s.url(), "HTTPS_PROXY": s.url(),
		"no_proxy": np, "NO_PROXY": np,
	}
	var b strings.Builder
	b.WriteString(envBegin + "\n")
	for _, k := range proxyKeys {
		b.WriteString(k + `="` + values[k] + `"` + "\n")
	}
	b.WriteString(envEnd + "\n")
	return b.String()
}

func aptText(s proxySpec) string {
	var b strings.Builder
	b.WriteString("// Managed by amastan-agent: the direct proxy from the appliance. Removed on uninstall.\n")
	b.WriteString(`Acquire::http::Proxy "` + s.url() + `/";` + "\n")
	b.WriteString(`Acquire::https::Proxy "` + s.url() + `/";` + "\n")
	for _, host := range aptDirectHosts(s.Bypass) {
		b.WriteString(`Acquire::http::Proxy::` + host + ` "DIRECT";` + "\n")
		b.WriteString(`Acquire::https::Proxy::` + host + ` "DIRECT";` + "\n")
	}
	return b.String()
}

// chromiumProxy is the Chrome / Chromium / Brave / Edge ProxySettings policy: set (and so locked)
// only when the appliance locks the proxy, as Windows sets its IE proxy lock only then. Without it
// Chrome follows the GNOME setting.
func chromiumProxy(s proxySpec) map[string]any {
	if !s.Lock {
		return map[string]any{}
	}
	return map[string]any{"ProxySettings": map[string]any{
		"ProxyMode":       "fixed_servers",
		"ProxyServer":     s.hostPort(),
		"ProxyBypassList": chromeBypass(s.Bypass),
	}}
}

func firefoxProxy(s proxySpec) map[string]any {
	return map[string]any{"Proxy": map[string]any{
		"Mode":                        "manual",
		"Locked":                      s.Lock,
		"HTTPProxy":                   s.hostPort(),
		"UseHTTPProxyForAllProtocols": true,
		"Passthrough":                 firefoxPassthrough(s.Bypass),
	}}
}

// ApplyProxy sets the direct proxy machine-wide (parity row 8): GNOME (own dconf database listed in
// the profile, locks when the appliance locks the proxy, then dconf update), /etc/environment (a
// marked block, last so it wins; snapd restarted to read it), apt, and the proxy policy in every
// installed browser's policy file. Every writer runs even if one fails, so as much of the PC as
// possible is protected; any failure is returned, and the read-back then keeps the proxy not in
// place.
func (h *Host) ApplyProxy(ctx context.Context, netpol domain.NetworkPolicy) error {
	mu.Lock()
	defer mu.Unlock()
	s, err := specFrom(netpol)
	if err != nil {
		return err
	}
	if err := h.needRoot(); err != nil {
		return err
	}
	m, err := h.load()
	if err != nil {
		return err
	}
	s.AppliedAt = h.now().UTC().Format(time.RFC3339)
	var errs []error
	if h.Run.Has("dconf") {
		if err := h.writeDconf(ctx, m, s); err != nil {
			errs = append(errs, err)
		}
	} else if h.exists(gnomeShell) {
		errs = append(errs, errNoDconf)
	}
	envChanged, err := h.writeEnv(m, s)
	if err != nil {
		errs = append(errs, err)
	}
	if h.exists(aptDir) {
		if _, err := h.writeOwnFile(m, "network", aptFile, aptText(s)); err != nil {
			errs = append(errs, err)
		}
	}
	for _, t := range h.installedTargets() {
		keys := firefoxProxy(s)
		if t.family == familyChromium {
			keys = chromiumProxy(s)
		}
		if err := h.setPolicyKeys(m, "network", t, keys); err != nil {
			errs = append(errs, err)
		}
	}
	m.setApplied("network", s)
	if err := h.save(m); err != nil {
		errs = append(errs, err)
	}
	if envChanged {
		h.restartSnapd(ctx)
	}
	return errors.Join(errs...)
}

// writeOwnFile writes a whole file the agent owns and records it.
func (h *Host) writeOwnFile(m *Manifest, area, path, text string) (bool, error) {
	_, had, err := h.readFile(path)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	changed, err := h.writeFile(m, area, path, []byte(text))
	if err != nil {
		return false, err
	}
	created := !had
	if e := m.find(area, KindFile, path); e != nil {
		created = e.Created
	}
	m.record(Entry{Area: area, Kind: KindFile, Path: path, Created: created})
	return changed, nil
}

func (h *Host) writeDconf(ctx context.Context, m *Manifest, s proxySpec) error {
	profileChanged, err := h.writeProfileLine(m)
	if err != nil {
		return err
	}
	keyChanged, err := h.writeOwnFile(m, "network", dconfKeyfile, dconfKeyfileText(s))
	if err != nil {
		return err
	}
	locksChanged := false
	if s.Lock {
		if locksChanged, err = h.writeOwnFile(m, "network", dconfLocks, dconfLocksText); err != nil {
			return err
		}
	} else if locksChanged, err = h.removeFile(dconfLocks); err != nil {
		return err
	}
	if !profileChanged && !keyChanged && !locksChanged && h.dconfFresh() {
		return nil
	}
	if _, err := h.Run.Run(ctx, nil, "dconf", "update"); err != nil {
		return err
	}
	m.record(Entry{Area: "network", Kind: KindGenerated, Path: dconfDB})
	return nil
}

// dconfFresh: the compiled database exists and is not older than the agent's keyfiles.
func (h *Host) dconfFresh() bool {
	db, err := os.Stat(h.p(dconfDB))
	if err != nil {
		return false
	}
	for _, f := range []string{dconfKeyfile, dconfLocks} {
		if st, err := os.Stat(h.p(f)); err == nil && st.ModTime().After(db.ModTime()) {
			return false
		}
	}
	return true
}

// profileOK: the agent's database is the first system database, after the user database.
func profileOK(text string) bool {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "system-db:") {
			return l == dconfDBLine
		}
	}
	return false
}

// writeProfileLine puts system-db:amastan right after the user database (creating the profile when
// there is none), so the agent's values and locks come before any other system database.
func (h *Host) writeProfileLine(m *Manifest) (bool, error) {
	raw, had, err := h.readFile(dconfProfile)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", dconfProfile, err)
	}
	text := string(raw)
	if had && profileOK(text) {
		return false, nil
	}
	e := m.find("network", KindLine, dconfProfile)
	created := !had || (e != nil && e.Created)
	inserted := dconfDBLine + "\n"
	var out string
	if !had {
		out = "user-db:user\n" + inserted
	} else {
		if e != nil {
			text = stripLine(text, e.Inserted)
		}
		text = stripLine(text, dconfDBLine)
		out, inserted = insertAfterUserDB(text)
	}
	changed, err := h.writeFile(m, "network", dconfProfile, []byte(out))
	if err != nil {
		return false, err
	}
	m.record(Entry{Area: "network", Kind: KindLine, Path: dconfProfile, Created: created})
	m.find("network", KindLine, dconfProfile).Inserted = inserted
	return changed, nil
}

func insertAfterUserDB(text string) (out, inserted string) {
	i := 0
	for i < len(text) {
		end := strings.IndexByte(text[i:], '\n')
		line := text[i:]
		if end >= 0 {
			line = text[i : i+end]
		}
		if strings.HasPrefix(strings.TrimSpace(line), "user-db:") {
			if end < 0 { // last line, no newline
				return text + "\n" + dconfDBLine, "\n" + dconfDBLine
			}
			at := i + end + 1
			return text[:at] + dconfDBLine + "\n" + text[at:], dconfDBLine + "\n"
		}
		if end < 0 {
			break
		}
		i += end + 1
	}
	return dconfDBLine + "\n" + text, dconfDBLine + "\n"
}

// stripLine takes out the exact text the agent inserted, or else any line that is exactly it.
func stripLine(text, inserted string) string {
	if inserted == "" {
		return text
	}
	if strings.Contains(text, inserted) && strings.Contains(inserted, "\n") {
		return strings.Replace(text, inserted, "", 1)
	}
	want := strings.TrimSpace(inserted)
	lines := strings.SplitAfter(text, "\n")
	var b strings.Builder
	for _, l := range lines {
		if strings.TrimSpace(l) == want {
			continue
		}
		b.WriteString(l)
	}
	return b.String()
}

func foreignProfileLines(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "system-db:") && l != dconfDBLine {
			out = append(out, l)
		}
	}
	return out
}

// writeEnv puts the agent's block at the end of /etc/environment (the last assignment wins), and
// keeps every other byte. Inserted records the newline the agent had to add before its block.
func (h *Host) writeEnv(m *Manifest, s proxySpec) (bool, error) {
	raw, had, err := h.readFile(envPath)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", envPath, err)
	}
	e := m.find("network", KindBlock, envPath)
	sep, created := "", !had
	if e != nil {
		sep, created = e.Inserted, e.Created
	}
	base := stripBlock(string(raw), sep)
	sep = ""
	if base != "" && !strings.HasSuffix(base, "\n") {
		sep = "\n"
	}
	changed, err := h.writeFile(m, "network", envPath, []byte(base+sep+envBlock(s)))
	if err != nil {
		return false, err
	}
	m.record(Entry{Area: "network", Kind: KindBlock, Path: envPath, Created: created})
	m.find("network", KindBlock, envPath).Inserted = sep
	return changed, nil
}

// stripBlock takes the agent's block out, and the newline it added before it when the block was
// last.
func stripBlock(text, sep string) string {
	i := strings.Index(text, envBegin)
	if i < 0 {
		return text
	}
	end := len(text)
	if j := strings.Index(text[i:], envEnd); j >= 0 {
		end = i + j + len(envEnd)
		if end < len(text) && text[end] == '\n' {
			end++
		}
	}
	before, after := text[:i], text[end:]
	if after == "" && sep != "" {
		before = strings.TrimSuffix(before, sep)
	}
	return before + after
}

// envValues reads /etc/environment as pam_env does: KEY=VALUE lines, a leading "export " skipped
// (pam_env takes it for bash compatibility, so `export https_proxy=…` is an assignment too: L2 N2),
// quotes removed, the last assignment of a key wins.
func envValues(text string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(l, "export "); ok {
			l = strings.TrimSpace(rest)
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

func foreignProxyKeys(text string) []string {
	vals := envValues(text)
	var out []string
	for _, k := range append(append([]string(nil), proxyKeys...), "ftp_proxy", "FTP_PROXY", "all_proxy", "ALL_PROXY") {
		if _, ok := vals[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// ProxyInPlace reads every place back against what the agent last set (the ledger) and the gateway
// the appliance last sent; the proxy is in place only when every place reads back right. why names
// each place that does not.
func (h *Host) ProxyInPlace(ctx context.Context) (bool, []string) {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		return false, []string{err.Error()}
	}
	var s proxySpec
	if !m.applied("network", &s) {
		return false, []string{"the proxy was never set on this PC"}
	}
	var why []string
	if moved := h.gatewayMoved(s); moved != "" {
		why = append(why, moved)
	}
	// L2 N1: a boot restore that loaded nothing left the PC without its anti-bypass table until
	// the service loaded it again; the first report says so (proxy_ok=false, the code refused).
	if st, failed := h.restoreFailure(); failed {
		why = append(why, "the anti-bypass table was not restored at boot ("+st.Code+"): "+st.Reason)
	}
	if h.Run.Has("dconf") {
		why = append(why, h.checkDconf(s)...)
	} else if h.exists(gnomeShell) {
		why = append(why, errNoDconf.Error())
	}
	why = append(why, h.checkEnv(s)...)
	if h.exists(aptDir) {
		why = append(why, h.checkApt(ctx, s)...)
	}
	for _, t := range h.installedTargets() {
		keys := firefoxProxy(s)
		if t.family == familyChromium {
			keys = chromiumProxy(s)
		}
		why = append(why, h.checkPolicyKeys(t, keys)...)
	}
	return len(why) == 0, why
}

// gatewayMoved: the reconciler hands Observe no desired state, so a new gateway is learnt from the
// last report the appliance accepted (runtime-status.json, written after each successful
// heartbeat with that tick's network section). A report older than the agent's apply is ignored,
// so a failed report never makes the proxy flap.
func (h *Host) gatewayMoved(s proxySpec) string {
	raw, err := os.ReadFile(filepath.Join(h.stateDir(), "runtime-status.json"))
	if err != nil {
		return ""
	}
	var rs state.RuntimeStatus
	if json.Unmarshal(raw, &rs) != nil || !strings.EqualFold(rs.ProxyMode, "direct") || rs.GatewayHost == "" || rs.HTTPPort <= 0 {
		return ""
	}
	if rs.GatewayHost == s.Gateway && rs.HTTPPort == s.Port {
		return ""
	}
	reported, err1 := time.Parse(time.RFC3339, rs.LastHeartbeat)
	applied, err2 := time.Parse(time.RFC3339, s.AppliedAt)
	if err1 != nil || err2 != nil || !reported.After(applied) {
		return ""
	}
	return "the appliance now sends gateway " + net.JoinHostPort(rs.GatewayHost, strconv.Itoa(rs.HTTPPort)) +
		", the PC is set to " + s.hostPort()
}

func (h *Host) checkFile(path, want string) []string {
	got, had, err := h.readFile(path)
	switch {
	case err != nil:
		return []string{path + ": " + err.Error()}
	case !had:
		return []string{path + ": missing"}
	case string(got) != want:
		return []string{path + ": changed"}
	}
	return nil
}

func (h *Host) checkDconf(s proxySpec) []string {
	var why []string
	raw, _, err := h.readFile(dconfProfile)
	if err != nil || !profileOK(string(raw)) {
		why = append(why, dconfProfile+": "+dconfDBLine+" is not the first system database")
	}
	why = append(why, h.checkFile(dconfKeyfile, dconfKeyfileText(s))...)
	if s.Lock {
		why = append(why, h.checkFile(dconfLocks, dconfLocksText)...)
	}
	if !h.dconfFresh() {
		why = append(why, dconfDB+": not compiled from the current keyfiles (dconf update)")
	}
	return why
}

func (h *Host) checkEnv(s proxySpec) []string {
	raw, _, err := h.readFile(envPath)
	if err != nil {
		return []string{envPath + ": " + err.Error()}
	}
	block := envBlock(s)
	if !strings.Contains(string(raw), block) {
		return []string{envPath + ": the agent's proxy block is missing or changed"}
	}
	got, want := envValues(string(raw)), envValues(block)
	var why []string
	for _, k := range proxyKeys {
		if got[k] != want[k] {
			why = append(why, envPath+": "+k+" is overridden after the agent's block")
		}
	}
	return why
}

func (h *Host) checkApt(ctx context.Context, s proxySpec) []string {
	why := h.checkFile(aptFile, aptText(s))
	if !h.Run.Has("apt-config") {
		return why
	}
	out, err := h.Run.Run(ctx, nil, "apt-config", "shell", "HTTP", "Acquire::http::Proxy", "HTTPS", "Acquire::https::Proxy")
	if err != nil {
		return append(why, "apt-config: "+err.Error())
	}
	got := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			got[k] = strings.Trim(v, `'"`)
		}
	}
	if got["HTTP"] != s.url()+"/" || got["HTTPS"] != s.url()+"/" {
		why = append(why, "apt uses another proxy ("+got["HTTP"]+")"+h.aptOverriders())
	}
	return why
}

// aptOverriders names the foreign apt files that set a proxy.
func (h *Host) aptOverriders() string {
	entries, err := os.ReadDir(h.p(aptDir))
	if err != nil {
		return ""
	}
	var names []string
	for _, e := range entries {
		if e.Name() == filepath.Base(aptFile) || !e.Type().IsRegular() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(h.p(aptDir), e.Name()))
		if err == nil && strings.Contains(strings.ToLower(string(b)), "::proxy") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return ""
	}
	return ": set in " + strings.Join(names, ", ")
}
