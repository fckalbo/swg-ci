//go:build linux

package linuxagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L1 item 4, parity row 3. Enrolment runs as root, before the service has an identity.
// Order: the bundle (pin and appliance address, integrity checked) -> the server checked against
// the bundle's data address -> the code read from a file or stdin -> one POST /pilot/enroll that
// must be the appliance's enrolment answer -> the pin compared -> only then anything is saved.

const (
	// DefaultBundleDir is where the per-appliance package installs the bundle.
	DefaultBundleDir = "/usr/share/amastan-agent/bundle"
	// ApplianceAddressFile names the appliance's roles in the bundle (written by the appliance
	// with the bundle, next to ca.crt and box-public-key.pem).
	ApplianceAddressFile = "appliance-address.json"
	// bundleCAName is the bundle CA kept with the state (the bundle may be a temporary copy).
	bundleCAName = "bundle-ca.crt"
	maxCodeFile  = 4096
	enrolTimeout = 30 * time.Second
)

// enrolPort is the enrolment port of the data role (HTTP :8010, never TLS). Tests change it to
// their server's port.
var enrolPort = "8010"

// ApplianceAddress is appliance-address.json: {"version":1,"data_address":"...","management_address":"..."}.
type ApplianceAddress struct {
	Version           int    `json:"version"`
	DataAddress       string `json:"data_address"`
	ManagementAddress string `json:"management_address,omitempty"`
}

func readApplianceAddress(bundleDir string) (ApplianceAddress, error) {
	path := filepath.Join(bundleDir, ApplianceAddressFile)
	if err := pin.AssertFileSecure(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ApplianceAddress{}, fmt.Errorf("the bundle names no data address (%s missing): the server cannot be checked; download the Linux bundle again from this appliance", ApplianceAddressFile)
		}
		return ApplianceAddress{}, fmt.Errorf("bundle integrity: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ApplianceAddress{}, err
	}
	var a ApplianceAddress
	if err := json.Unmarshal(raw, &a); err != nil || a.Version != 1 || strings.TrimSpace(a.DataAddress) == "" {
		return ApplianceAddress{}, fmt.Errorf("%s does not name the data address (version 1)", ApplianceAddressFile)
	}
	return a, nil
}

func sameHost(a, b string) bool {
	a, b = strings.Trim(strings.TrimSpace(a), "[]"), strings.Trim(strings.TrimSpace(b), "[]")
	if a == "" || b == "" {
		return false
	}
	pa, errA := netip.ParseAddr(a)
	pb, errB := netip.ParseAddr(b)
	if errA == nil && errB == nil {
		return pa.Unmap() == pb.Unmap()
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// CheckEnrolServer accepts only http://<the bundle's data address>:8010 and returns it normalised.
// The comparison is with the addresses the bundle names (finding ENROLL-GUARD-LITERAL: no address
// is written into the agent).
func CheckEnrolServer(server string, addr ApplianceAddress) (string, error) {
	want := "http://" + net.JoinHostPort(strings.Trim(addr.DataAddress, "[]"), enrolPort)
	if _, err := controlplane.ValidateBaseURL(server); err != nil {
		hint := err.Error()
		if hint == "forbidden_port" {
			hint = ":8080 is the Admin UI, on the management role"
		}
		return "", fmt.Errorf("--server refused (%s); enrol on %s", hint, want)
	}
	u, _ := url.Parse(strings.TrimSpace(server))
	if u.Scheme != "http" {
		return "", fmt.Errorf("--server refused: enrolment is plain HTTP on the data role (:%s is never TLS; :8443 is the control plane after enrolment); enrol on %s", enrolPort, want)
	}
	if u.Port() != enrolPort {
		return "", fmt.Errorf("--server refused: enrolment is on port %s of the data role; enrol on %s", enrolPort, want)
	}
	host := u.Hostname()
	if addr.ManagementAddress != "" && sameHost(host, addr.ManagementAddress) && !sameHost(host, addr.DataAddress) {
		return "", fmt.Errorf("--server refused: %s is this appliance's management address (Admin UI, SSH); enrol on its data address %s", host, want)
	}
	if !sameHost(host, addr.DataAddress) {
		return "", fmt.Errorf("--server refused: %s is not this appliance's data address (%s); enrol on %s", host, addr.DataAddress, want)
	}
	return "http://" + net.JoinHostPort(strings.ToLower(host), enrolPort), nil
}

// preseedOwnerOK: who may own a preseeded code file (round 3): root, or the user the agent runs
// as (root under postinst; the tests run as a user and set the root rule themselves, as the pin
// tests do for the bundle files).
var preseedOwnerOK = func(uid uint32) bool { return uid == 0 || int(uid) == os.Geteuid() }

// readCode takes the one-time code from a file only its owner can read, or from stdin ("-"). A
// preseeded code file (left for the unattended postinst) must also be root's.
func readCode(codeFile string, preseeded bool, stdin io.Reader) (string, error) {
	var raw []byte
	if codeFile == "-" {
		b, err := io.ReadAll(io.LimitReader(stdin, maxCodeFile+1))
		if err != nil {
			return "", fmt.Errorf("read the code from stdin: %w", err)
		}
		raw = b
	} else {
		f, err := os.OpenFile(codeFile, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) {
				return "", fmt.Errorf("the code file %s is a symlink: refused", codeFile)
			}
			return "", fmt.Errorf("the code file: %w", err)
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("the code file %s is not a plain file", codeFile)
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			return "", fmt.Errorf("the code file %s has mode %#o: others can read it; chmod 600 it first", codeFile, perm)
		}
		if preseeded {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return "", fmt.Errorf("the code file %s: owner unknown: refused", codeFile)
			}
			if !preseedOwnerOK(st.Uid) {
				return "", fmt.Errorf("the code file %s is owned by uid %d, not by root: refused; chown root:root it first", codeFile, st.Uid)
			}
		}
		b, err := io.ReadAll(io.LimitReader(f, maxCodeFile+1))
		if err != nil {
			return "", err
		}
		raw = b
	}
	if len(raw) > maxCodeFile {
		return "", errors.New("the code file is too large to hold an enrolment code")
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			return line, nil
		}
	}
	return "", errors.New("no enrolment code in the input")
}

type enrolAnswer struct {
	DeviceID     string `json:"device_id"`
	DeviceToken  string `json:"device_token"`
	AppliancePin struct {
		CASHA256     string `json:"ca_sha256"`
		BoxKeySHA256 string `json:"box_key_sha256"`
	} `json:"appliance_pin"`
}

var errNotEnrolService = errors.New("did not answer as the appliance's enrolment service")

// postEnrol sends the one enrolment request. No proxy from the environment (the PC's proxy is
// the appliance's data :80 once the network area applies it), no redirect followed.
func postEnrol(ctx context.Context, base, code, hostname string) (enrolAnswer, error) {
	body, _ := json.Marshal(map[string]string{"code": code, "hostname": hostname, "os": "linux"})
	ctx, cancel := context.WithTimeout(ctx, enrolTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/pilot/enroll", bytes.NewReader(body))
	if err != nil {
		return enrolAnswer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	hc := &http.Client{Transport: tr, Timeout: enrolTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return enrolAnswer{}, fmt.Errorf("%s: %w", base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return enrolAnswer{}, fmt.Errorf("%w (HTTP %d redirect, not followed)", errNotEnrolService, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Detail any `json:"detail"`
		}
		if json.Unmarshal(raw, &refusal) == nil && refusal.Detail != nil {
			d, _ := json.Marshal(refusal.Detail)
			return enrolAnswer{}, fmt.Errorf("the appliance refused the enrolment (HTTP %d): %s", resp.StatusCode, d)
		}
		return enrolAnswer{}, fmt.Errorf("%w (HTTP %d, not a JSON answer)", errNotEnrolService, resp.StatusCode)
	}
	var a enrolAnswer
	if err := json.Unmarshal(raw, &a); err != nil || a.DeviceID == "" || a.DeviceToken == "" {
		return enrolAnswer{}, fmt.Errorf("%w (HTTP 200 without a device identity)", errNotEnrolService)
	}
	return a, nil
}

func cmdEnroll(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var server, codeFile, preseed string
	bundleDir, bundleSet := DefaultBundleDir, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--code" || a == "-code" || strings.HasPrefix(a, "--code=") || strings.HasPrefix(a, "-code=") {
			fmt.Fprintln(stderr, "ERROR: the enrolment code is never taken on the command line (other users can read it there); put it in a file only you can read and use --code-file FILE, or --code-file - to read it from stdin")
			return 2
		}
		val := func() (string, bool) {
			if k, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(k, "--") {
				return v, true
			}
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		name, _, _ := strings.Cut(a, "=")
		var ok bool
		switch name {
		case "--server":
			server, ok = val()
		case "--code-file":
			codeFile, ok = val()
		case "--bundle":
			bundleDir, ok = val()
			bundleSet = true
		case "--preseed":
			preseed, ok = val()
		default:
			fmt.Fprintf(stderr, "ERROR: unknown option\n\n%s", usageText)
			return 2
		}
		if !ok {
			fmt.Fprintf(stderr, "ERROR: %s needs a value\n", name)
			return 2
		}
	}
	if preseed != "" {
		if server != "" || codeFile != "" || bundleSet {
			fmt.Fprintf(stderr, "ERROR: --preseed DIR takes the server, code and bundle from DIR\n\n%s", usageText)
			return 2
		}
		return cmdEnrollPreseed(preseed, stdout, stderr)
	}
	if server == "" || codeFile == "" {
		fmt.Fprintf(stderr, "ERROR: enroll needs --server and --code-file\n\n%s", usageText)
		return 2
	}
	code, err := enroll(context.Background(), server, codeFile, false, bundleDir, stdin, stdout)
	if err != nil {
		msg := err.Error()
		if code != "" {
			msg = strings.ReplaceAll(msg, code, "[enrolment code]")
		}
		fmt.Fprintln(stderr, "ERROR:", msg)
		return 1
	}
	return 0
}

// enroll returns the code it read (for redaction) and the outcome. preseeded: the code file was
// left for the unattended enrolment (enroll --preseed), and must be root's.
func enroll(ctx context.Context, server, codeFile string, preseeded bool, bundleDir string, stdin io.Reader, stdout io.Writer) (string, error) {
	addr, err := readApplianceAddress(bundleDir)
	if err != nil {
		return "", err
	}
	base, err := CheckEnrolServer(server, addr)
	if err != nil {
		return "", err
	}
	// The trust anchor comes from the bundle, never from the network (F-002); read before the
	// one-time code is spent.
	bundlePin, err := pin.FromBundleDir(bundleDir, pin.SourceEnrol)
	if err != nil {
		return "", fmt.Errorf("cannot enrol without the appliance key from the bundle (download the Linux bundle again): %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(bundleDir, pin.BundleCAFile))
	if err != nil {
		return "", err
	}
	code, err := readCode(codeFile, preseeded, stdin)
	if err != nil {
		return "", err
	}
	if err := state.EnsurePrivateDir(state.Dir()); err != nil {
		return code, err
	}
	hostname, _ := os.Hostname()
	ans, err := postEnrol(ctx, base, code, hostname)
	if err != nil {
		if errors.Is(err, errNotEnrolService) {
			return code, fmt.Errorf("%s %v: nothing saved; check --server is this appliance's data address on :%s", base, err, enrolPort)
		}
		return code, fmt.Errorf("%v: nothing saved", err)
	}
	if err := bundlePin.MatchEnrol(ans.AppliancePin.CASHA256, ans.AppliancePin.BoxKeySHA256); err != nil {
		return code, fmt.Errorf("enrolment aborted, nothing saved: this bundle is not from the appliance that answered (%w)", err)
	}
	caPath := filepath.Join(state.Dir(), bundleCAName)
	if err := state.WriteAtomic(caPath, caPEM, 0o644); err != nil {
		return code, fmt.Errorf("keep the bundle CA: %w", err)
	}
	// One write (round 3): the token, its pin and the reset of the anti-replay marks and cached
	// desired state (F-115) are on disk together or not at all; a failure leaves no live token.
	store := identity.NewStore()
	if err := store.SaveEnrolment(ctx, ports.Identity{DeviceID: ans.DeviceID, DeviceToken: ans.DeviceToken, Server: base, CACertPath: caPath}, bundlePin); err != nil {
		return code, fmt.Errorf("enrolment not saved, this PC is not enrolled: %w", err)
	}
	fmt.Fprintf(stdout, "Enrolled device_id=%s\nToken protected by %s.\n", ans.DeviceID, identity.LinuxProtector())
	return code, nil
}
