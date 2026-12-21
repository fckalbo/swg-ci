//go:build linux

package linuxagent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/diagnostics"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/software"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L6 (parity row 16): `amastan-agent support-bundle`, the Linux counterpart of
// scripts/pilot/Collect-SWG-Support.ps1. Same content classes, same state.json redaction, plus a
// scrub of every file for the device token, bearer tokens, JWTs, enrolment codes and private keys.
// Nothing is sent anywhere; the operator decides who gets the file.

// supportSystem is what the bundle reads; tests point Root at a temp tree and fake the tools.
type supportSystem struct {
	Root     string // prefix for system files ("" = the real filesystem)
	Run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	Euid     func() int
	Now      func() time.Time
	Hostname func() (string, error)
	Chown    func(f *os.File) error
}

var supportHost = supportSystem{
	Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
		return cmd.CombinedOutput()
	},
	Euid:     os.Geteuid,
	Now:      time.Now,
	Hostname: os.Hostname,
	Chown:    func(f *os.File) error { return f.Chown(0, 0) },
}

func (s supportSystem) path(p string) string {
	if s.Root == "" {
		return p
	}
	return filepath.Join(s.Root, p)
}

// Keys of state.json that never leave the PC (the Windows list, then the Linux pin fields).
var redactKeys = []string{"device_token", "device_token_enc", "desired_state_json", "signed_counters", "appliance_pin", "appliance_pin_enc"}

var redactKeyName = regexp.MustCompile(`(?i)token|secret|passw|_key|key_|code|cred|_enc$`)

var scrubRules = []struct {
	re  *regexp.Regexp
	rep string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "<redacted private key>"},
	{regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+`), "${1}<redacted>"},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+`), "<redacted>"},
	{regexp.MustCompile(`(?i)(--code(?:-file)?[= ]+)\S+`), "${1}<redacted>"},
	{regexp.MustCompile(`(?i)("code"\s*:\s*"|enrol\w*[_ ]code\s*[:=]\s*"?)[^"\s,}]+`), "${1}<redacted>"},
	{regexp.MustCompile(`(?i)((?:device_)?token["']?\s*[:=]\s*["']?)[^"'\s,}]+`), "${1}<redacted>"},
}

type supportFile struct {
	name string
	body []byte
}

func cmdSupportBundle(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", ".", "directory for the zip")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	h := supportHost
	if h.Euid() != 0 {
		fmt.Fprintln(stderr, "ERROR: run it as root (sudo amastan-agent support-bundle): the bundle reads root-only state and is written root 0600")
		return 1
	}
	ctx := context.Background()
	host, _ := h.Hostname()
	host = regexp.MustCompile(`[^A-Za-z0-9.-]`).ReplaceAllString(host, "_")
	if host == "" {
		host = "unknown"
	}
	name := fmt.Sprintf("amastan-agent-support-%s-%s.zip", host, h.Now().Format("20060102-150405"))
	dest := filepath.Join(*out, name)

	// state.json as found, before anything else runs (status opens the store, which may reseal
	// a legacy clear token and rewrite the file).
	rawState, stateErr := os.ReadFile(state.Path())
	files := collectSupport(ctx, h, rawState, stateErr)
	secrets := tokenValues(ctx, rawState)
	for i := range files {
		files[i].body = scrub(files[i].body, secrets)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	var list strings.Builder
	for _, f := range files {
		fmt.Fprintf(&list, "%s\t%d bytes\n", f.name, len(f.body))
	}
	contents := "Amastan agent support bundle (Linux). Secrets removed: device token (clear and sealed), " +
		"desired state, signed counters, appliance pin, bearer tokens, JWTs, enrolment codes, private keys. " +
		"Never included: the token key file, systemd credentials, the enrolment code file.\n\n" + list.String()
	files = append([]supportFile{{"CONTENTS.txt", []byte(contents)}}, files...)

	if err := writeSupportZip(h, dest, files); err != nil {
		fmt.Fprintln(stderr, "ERROR:", err)
		return 1
	}
	fmt.Fprintf(stdout, "Support bundle: %s (root 0600). Nothing was sent anywhere.\nContains:\n", dest)
	for _, f := range files {
		fmt.Fprintf(stdout, "  %s\n", f.name)
	}
	return 0
}

func writeSupportZip(h supportSystem, dest string, files []supportFile) error {
	fh, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("cannot create %s (it must not exist yet): %w", dest, err)
	}
	ok := false
	defer func() {
		if !ok {
			fh.Close()
			_ = os.Remove(dest)
		}
	}()
	if err := fh.Chmod(0o600); err != nil {
		return err
	}
	if err := h.Chown(fh); err != nil {
		return fmt.Errorf("cannot give %s to root: %w", dest, err)
	}
	zw := zip.NewWriter(fh)
	for _, f := range files {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: h.Now()})
		if err != nil {
			return err
		}
		if _, err := w.Write(f.body); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := fh.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func collectSupport(ctx context.Context, h supportSystem, rawState []byte, stateErr error) []supportFile {
	run := func(b *bytes.Buffer, name string, args ...string) {
		fmt.Fprintf(b, "$ %s %s\n", filepath.Base(name), strings.Join(args, " "))
		out, err := h.Run(ctx, name, args...)
		b.Write(out)
		if err != nil {
			fmt.Fprintf(b, "ERROR: %v\n", err)
		}
		b.WriteString("\n")
	}
	file := func(b *bytes.Buffer, p string, filter func(string) bool) {
		raw, err := os.ReadFile(h.path(p))
		if err != nil {
			fmt.Fprintf(b, "== %s: %v\n\n", p, errors.Unwrap(err))
			return
		}
		fmt.Fprintf(b, "== %s\n", p)
		for _, line := range strings.Split(string(raw), "\n") {
			if filter == nil || filter(line) {
				b.WriteString(line + "\n")
			}
		}
		b.WriteString("\n")
	}
	var out []supportFile
	add := func(name string, b *bytes.Buffer) { out = append(out, supportFile{name, b.Bytes()}) }

	var sys bytes.Buffer
	file(&sys, "/etc/os-release", nil)
	run(&sys, "/usr/bin/uname", "-a")
	hn, _ := h.Hostname()
	fmt.Fprintf(&sys, "hostname: %s\n", hn)
	add("system.txt", &sys)

	var svc bytes.Buffer
	run(&svc, "/usr/bin/systemctl", "status", "amastan-agent", "--no-pager", "-l")
	run(&svc, "/usr/bin/systemctl", "show", "amastan-agent", "-p", "ActiveState,SubState,MainPID,NRestarts,Result,ExecMainStartTimestamp,FragmentPath,User,CapabilityBoundingSet,ProtectSystem,ReadWritePaths")
	add("service.txt", &svc)

	var ps bytes.Buffer
	run(&ps, "/usr/bin/ps", "-C", "amastan-agent", "-o", "pid,user,lstart,args")
	add("processes.txt", &ps)

	var st bytes.Buffer
	cmdStatus(&st, &st)
	add("agent-status.txt", &st)

	var ver bytes.Buffer
	fmt.Fprintf(&ver, "agent build: %s\n", diagnostics.Version)
	run(&ver, "/usr/bin/dpkg-query", "-W", "-f=${Package} ${Version} ${db:Status-Abbrev}\n", "amastan-agent")
	if sum, err := fileSHA(h.path("/usr/bin/amastan-agent")); err == nil {
		fmt.Fprintf(&ver, "/usr/bin/amastan-agent sha256 %s\n", sum)
	}
	if rec, ok := software.LoadUpdateRecord(); ok {
		raw, _ := json.MarshalIndent(rec, "", "  ")
		fmt.Fprintf(&ver, "last agent update:\n%s\n", raw)
	}
	add("agent-version.txt", &ver)

	var sig bytes.Buffer
	sig.WriteString("dpkg --verify: no output means every packaged file matches the package's checksums.\n")
	run(&sig, "/usr/bin/dpkg", "--verify", "amastan-agent")
	sig.WriteString("Appliance bundle (pin) files, fingerprints only:\n")
	for _, f := range []string{"ca.crt", "box-public-key.pem", "appliance-address.json"} {
		p := filepath.Join(DefaultBundleDir, f)
		if sum, err := fileSHA(h.path(p)); err == nil {
			fmt.Fprintf(&sig, "  %s sha256 %s\n", p, sum)
		} else {
			fmt.Fprintf(&sig, "  %s: %v\n", p, errors.Unwrap(err))
		}
	}
	add("signature.txt", &sig)

	var px bytes.Buffer
	file(&px, "/etc/environment", func(l string) bool { return strings.Contains(strings.ToLower(l), "proxy") })
	for _, p := range []string{
		"/etc/dconf/profile/user", "/etc/dconf/db/amastan.d/00-amastan-proxy", "/etc/dconf/db/amastan.d/locks/00-amastan-proxy",
		"/etc/apt/apt.conf.d/99zz-amastan-proxy", // linuxpolicy aptFile
		"/etc/opt/chrome/policies/managed/amastan.json", "/etc/chromium/policies/managed/amastan.json",
		"/etc/chromium-browser/policies/managed/amastan.json", "/var/snap/chromium/current/policies/managed/amastan.json",
		"/etc/brave/policies/managed/amastan.json", "/etc/opt/edge/policies/managed/amastan.json",
		"/etc/firefox/policies/policies.json", "/etc/firefox-esr/policies/policies.json",
	} {
		if _, err := os.Stat(h.path(p)); err == nil {
			file(&px, p, nil)
		}
	}
	file(&px, filepath.Join(state.Dir(), linuxpolicy.ManifestFile), nil)
	add("proxy.txt", &px)

	var ca bytes.Buffer
	matches, _ := filepath.Glob(h.path("/usr/local/share/ca-certificates/*"))
	for _, m := range matches {
		base := filepath.Base(m)
		if !strings.Contains(strings.ToLower(base), "amastan") && !strings.Contains(strings.ToLower(base), "swg") {
			continue
		}
		describeCert(&ca, m, "/usr/local/share/ca-certificates/"+base)
	}
	file(&ca, filepath.Join(state.Dir(), "trust-manifest.json"), nil)
	add("ca-trust.txt", &ca)

	var nw bytes.Buffer
	run(&nw, "/usr/sbin/ip", "addr")
	run(&nw, "/usr/sbin/ip", "route")
	file(&nw, "/etc/resolv.conf", nil)
	run(&nw, "/usr/sbin/nft", "list", "table", "inet", linuxpolicy.TableName)
	add("network.txt", &nw)

	var ev bytes.Buffer
	run(&ev, "/usr/bin/journalctl", "-u", "amastan-agent", "-u", "amastan-agent-update", "-u", "amastan-agent-install-*",
		"--since=-48h", "-n", "2000", "--no-pager", "-o", "short-iso")
	add("events.txt", &ev)

	out = append(out, supportFile{"state-redacted.json", redactedState(rawState, stateErr)})
	for _, n := range []string{"runtime-status.json", "software-job.json"} {
		if raw, err := os.ReadFile(filepath.Join(state.Dir(), n)); err == nil {
			out = append(out, supportFile{n, raw})
		}
	}
	return out
}

func redactedState(raw []byte, err error) []byte {
	if err != nil {
		return []byte(fmt.Sprintf("state.json could not be read: %v\n", errors.Unwrap(err)))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return []byte("state.json could not be parsed\n")
	}
	for _, k := range redactKeys {
		if _, ok := m[k]; ok {
			m[k] = "<redacted>"
		}
	}
	for k := range m {
		if redactKeyName.MatchString(k) {
			m[k] = "<redacted>"
		}
	}
	out, _ := json.MarshalIndent(m, "", "  ")
	return append(out, '\n')
}

// tokenValues: the device token as stored (clear in an old state.json) and as the store opens it.
func tokenValues(ctx context.Context, raw []byte) []string {
	var v []string
	if len(raw) > 0 {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			for _, k := range []string{"device_token", "device_token_enc", "appliance_pin_enc"} {
				if s, ok := m[k].(string); ok && len(s) >= 6 {
					v = append(v, s)
				}
			}
		}
	}
	if id, err := identity.NewStore().Load(ctx); err == nil && len(id.DeviceToken) >= 6 {
		v = append(v, id.DeviceToken)
	}
	if raw, err := os.ReadFile(filepath.Join(state.Dir(), "device-token.key")); err == nil {
		if k := strings.TrimSpace(string(raw)); len(k) >= 6 {
			v = append(v, k)
		}
	}
	return v
}

func scrub(b []byte, secrets []string) []byte {
	s := string(b)
	for _, sec := range secrets {
		s = strings.ReplaceAll(s, sec, "<redacted>")
	}
	for _, r := range scrubRules {
		s = r.re.ReplaceAllString(s, r.rep)
	}
	return []byte(s)
}

func fileSHA(p string) (string, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(raw)
	return hex.EncodeToString(s[:]), nil
}

func describeCert(b *bytes.Buffer, path, shown string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(b, "%s: %v\n", shown, errors.Unwrap(err))
		return
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		fmt.Fprintf(b, "%s: not a PEM certificate\n", shown)
		return
	}
	s := sha256.Sum256(block.Bytes)
	fmt.Fprintf(b, "%s sha256(DER) %s", shown, hex.EncodeToString(s[:]))
	if c, err := x509.ParseCertificate(block.Bytes); err == nil {
		fmt.Fprintf(b, " subject %q not_after %s", c.Subject.String(), c.NotAfter.UTC().Format(time.RFC3339))
	}
	b.WriteString("\n")
}
