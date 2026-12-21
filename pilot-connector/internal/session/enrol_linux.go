//go:build linux

package session

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// The appliance check code: the same rule as the Windows setup (W7-SETUP internal/setup
// checkcode.go and the sidecar's setup_anchors.setup_check_code, one shared fixture): lowercase
// RFC 4648 base32, no padding, of the first 16 bytes of
// SHA-256("amastan-setup-pin/v1\n" + ca_sha256 + "\n" + box_key_sha256 + "\n"), where the two
// fingerprints are the lowercase hex SHA-256 of the bundle CA's DER and of the box key's DER (the
// pair the enrolment answer's appliance_pin carries). The console shows it under Computers › Add
// computers; the person compares the two before typing the enrolment code.
const checkCodeDomain = "amastan-setup-pin/v1"

var checkB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// CheckCode is the appliance check code for a CA fingerprint and a box key fingerprint.
func CheckCode(caSHA256Hex, boxKeySHA256Hex string) (string, error) {
	var norm [2]string
	for i, s := range []string{caSHA256Hex, boxKeySHA256Hex} {
		s = strings.ToLower(strings.TrimSpace(s))
		if b, err := hex.DecodeString(s); err != nil || len(b) != sha256.Size {
			return "", fmt.Errorf("fingerprint %q is not 64 hex characters", s)
		}
		norm[i] = s
	}
	sum := sha256.Sum256([]byte(checkCodeDomain + "\n" + norm[0] + "\n" + norm[1] + "\n"))
	return strings.ToLower(checkB32.EncodeToString(sum[:16])), nil
}

// DefaultBundleDir is where the per-appliance package installs the bundle (L1).
const DefaultBundleDir = "/usr/share/amastan-agent/bundle"

const applianceAddressFile = "appliance-address.json"

// enrolPort: enrolment is plain HTTP on the data role's :8010 (never TLS).
const enrolPort = "8010"

// errNoBundle: a generic package (no appliance files).
var errNoBundle = errors.New("no appliance bundle")

// bundleTarget reads the bundle the package installed: the enrolment address (from the data
// address it names) and the check code (from the CA and box key, checked like the root enrol
// command checks them). The root `amastan-agent enroll` checks all of it again.
func bundleTarget(dir string) (server, code string, err error) {
	addrPath := filepath.Join(dir, applianceAddressFile)
	if _, err := os.Lstat(addrPath); errors.Is(err, os.ErrNotExist) {
		return "", "", errNoBundle
	}
	if err := pin.AssertFileSecure(addrPath); err != nil {
		return "", "", err
	}
	raw, err := os.ReadFile(addrPath)
	if err != nil {
		return "", "", err
	}
	var a struct {
		Version     int    `json:"version"`
		DataAddress string `json:"data_address"`
	}
	if json.Unmarshal(raw, &a) != nil || a.Version != 1 || strings.TrimSpace(a.DataAddress) == "" {
		return "", "", fmt.Errorf("%s does not name the data address (version 1)", applianceAddressFile)
	}
	host := strings.Trim(strings.TrimSpace(a.DataAddress), "[]")
	if strings.ContainsAny(host, "/@ ?#") {
		return "", "", fmt.Errorf("%s: %q is not an address", applianceAddressFile, host)
	}
	p, err := pin.FromBundleDir(dir, pin.SourceEnrol)
	if err != nil {
		return "", "", err
	}
	code, err = CheckCode(p.CASHA256, p.BoxKeySHA256)
	if err != nil {
		return "", "", err
	}
	return "http://" + net.JoinHostPort(host, enrolPort), code, nil
}

// cliHint is the terminal way, for a generic package or a session without the window.
func cliHint(server string) string {
	if server == "" {
		server = "http://<data address>:" + enrolPort
	}
	return "sudo amastan-agent enroll --server " + server + " --code-file FILE"
}

// redact removes the enrolment code from text shown to the person (the root command never prints
// it; this is belt and braces).
func redact(text, code string) string {
	if code == "" {
		return text
	}
	return strings.ReplaceAll(text, code, "***")
}

const enrolTimeout = 3 * time.Minute

// Enrol is the first-run enrolment window: it shows the appliance and its check code, asks for the
// enrolment code, and gives the code to `amastan-agent enroll --code-file -` on stdin through
// pkexec (an administrator password). The code is never on a command line and never logged.
// Returns 0 when this PC was enrolled.
func (h *Helper) Enrol(ctx context.Context, stderr io.Writer) int {
	if h.Sys.Geteuid() == 0 {
		fmt.Fprintln(stderr, ErrRoot)
		return 1
	}
	h.defaults()
	env := h.Env()
	if env.Hello.Status == "" {
		env = Detect(ctx, h.Sys)
	}
	l := h.Lang
	title := l.T("enrol.title")
	printErr := func(s string) { fmt.Fprintln(stderr, s) }
	dir := h.BundleDir
	if dir == "" {
		dir = DefaultBundleDir
	}
	server, check, err := bundleTarget(dir)
	if errors.Is(err, errNoBundle) {
		message(ctx, h.Sys, env, l, "info", title, l.T("enrol.noBundle", cliHint("")), printErr)
		return 1
	}
	if err != nil {
		message(ctx, h.Sys, env, l, "error", title, l.T("enrol.badBundle", err.Error()), printErr)
		return 1
	}
	if !env.Display || !env.Dialogs {
		printErr(l.T("enrol.noWindow", "zenity", cliHint(server)))
		return 1
	}
	if !h.Sys.Have(pkexecTool) {
		message(ctx, h.Sys, env, l, "error", title, l.T("enrol.noPkexec", "pkexec", cliHint(server)), printErr)
		return 1
	}
	note := ""
	for ctx.Err() == nil {
		text := l.T("enrol.body", server, check)
		if note != "" {
			text = note + "\n\n" + text
		}
		res, err := h.Sys.Run(ctx, Cmd{Path: zenityTool, Env: zenityEnv(l), Args: []string{
			"--entry", "--no-markup", "--title=" + title, "--text=" + text, "--width=520",
			"--ok-label=" + l.T("btn.enrol"), "--cancel-label=" + l.T("btn.cancel"),
		}})
		if err != nil || res.Exit != 0 {
			return 1 // cancelled or closed: nothing was sent
		}
		code := strings.TrimSpace(strings.SplitN(string(res.Stdout), "\n", 2)[0])
		if code == "" {
			note = l.T("enrol.empty")
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, enrolTimeout)
		out, err := h.Sys.Run(rctx, Cmd{Path: pkexecTool, Stdin: []byte(code + "\n"),
			Args: []string{agentBinary, "enroll", "--server", server, "--code-file", "-"}})
		cancel()
		shown := redact(strings.TrimSpace(string(out.Stdout)+"\n"+string(out.Stderr)), code)
		switch {
		case err != nil:
			message(ctx, h.Sys, env, l, "error", title, l.T("enrol.failed", plain(err.Error(), 600)), printErr)
			return 1
		case out.Exit == 0:
			h.Log.Printf("session helper: this PC was enrolled on %s", server)
			message(ctx, h.Sys, env, l, "info", title, l.T("enrol.done", server), printErr)
			return 0
		case out.Exit == 126 || out.Exit == 127:
			// pkexec: the password dialog was dismissed, or the person is not an administrator.
			message(ctx, h.Sys, env, l, "error", title, l.T("enrol.notAuthorized"), printErr)
			return 1
		default:
			h.Log.Printf("session helper: enrolment did not work (exit %d)", out.Exit)
			message(ctx, h.Sys, env, l, "error", title, l.T("enrol.failed", plain(lastLines(shown, 6), 1200)), printErr)
			note = l.T("enrol.retry")
		}
	}
	return 1
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
