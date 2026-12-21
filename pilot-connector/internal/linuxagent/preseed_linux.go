//go:build linux

package linuxagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
)

// W7-LINUX L7, parity row 22 (Windows: the silent MSI with a code): `apt install` enrols the PC
// with nobody signed in when the installer left a one-time code for it. The package's postinst
// runs `amastan-agent enroll --preseed /etc/amastan-agent` before the service first starts:
//
//	/etc/amastan-agent/enrol-code   the one-time code, root 0600 (never on a command line)
//	/etc/amastan-agent/bundle/      the pin file (ca.crt, box-public-key.pem, appliance-address.json)
//	                                for the generic package; the per-appliance package carries it
//	                                in /usr/share/amastan-agent/bundle instead
//
// The server is the data address the pin file names, on the enrolment port (:8010, plain HTTP,
// as on Windows); every check of `enroll` applies. The code file is removed once it is spent; a
// failure keeps it for a retry (`sudo amastan-agent enroll --preseed /etc/amastan-agent`).
const (
	PreseedDir       = "/etc/amastan-agent"
	PreseedCodeFile  = "enrol-code"
	PreseedBundleDir = "bundle"
)

func preseedBundleDir(dir string) string {
	if _, err := os.Lstat(filepath.Join(dir, PreseedBundleDir, ApplianceAddressFile)); err == nil {
		return filepath.Join(dir, PreseedBundleDir)
	}
	return DefaultBundleDir
}

func cmdEnrollPreseed(dir string, stdout, stderr io.Writer) int {
	ctx := context.Background()
	codePath := filepath.Join(dir, PreseedCodeFile)
	if _, err := os.Lstat(codePath); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stdout, "No preseeded enrolment code (%s): nothing to do.\n", codePath)
		return 0
	}
	if id, _ := identity.NewStore().Load(ctx); id.DeviceID != "" {
		// A live one-time code must not stay on disk: it is removed unused (it stays valid on the
		// appliance until it expires or is revoked there).
		if err := os.Remove(codePath); err != nil {
			fmt.Fprintf(stderr, "WARNING: this PC is already enrolled (device_id=%s); the unused code file %s could not be removed: %v\n", id.DeviceID, codePath, err)
			return 0
		}
		fmt.Fprintf(stdout, "This PC is already enrolled (device_id=%s): the preseeded code was not used and %s was removed.\n", id.DeviceID, codePath)
		return 0
	}
	bundleDir := preseedBundleDir(dir)
	addr, err := readApplianceAddress(bundleDir)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: preseeded enrolment: no usable pin file (put the bundle files in %s, or install the per-appliance package): %v\n",
			filepath.Join(dir, PreseedBundleDir), err)
		return 1
	}
	server := "http://" + net.JoinHostPort(strings.Trim(strings.TrimSpace(addr.DataAddress), "[]"), enrolPort)
	code, err := enroll(ctx, server, codePath, true, bundleDir, strings.NewReader(""), stdout)
	if err != nil {
		msg := err.Error()
		if code != "" {
			msg = strings.ReplaceAll(msg, code, "[enrolment code]")
		}
		fmt.Fprintf(stderr, "ERROR: preseeded enrolment on %s: %s\n", server, msg)
		return 1
	}
	if err := os.Remove(codePath); err != nil {
		fmt.Fprintf(stderr, "WARNING: the spent code file %s could not be removed: %v\n", codePath, err)
	}
	return 0
}
