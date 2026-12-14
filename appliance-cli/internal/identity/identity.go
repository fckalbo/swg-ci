// Package identity is the appliance id: one value per box, created by Setup.
//
// The same value is the licence deployment_id (the sidecar adopts it from the
// stack .env, SWG_APPLIANCE_ID) and the appliance_id a vendor break-glass
// bundle must name. It lives on the host, so the console and break-glass can
// read it with the stack down.
package identity

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Path is the identity file: one line, "dep-" and 16 lowercase hex digits,
// root:root 0644 (not secret: it is printed on the console and sent to the vendor).
const Path = "/var/lib/amastan/identity/appliance_id"

// DotenvKey carries the id into the stack .env for the sidecar.
const DotenvKey = "SWG_APPLIANCE_ID"

var idRE = regexp.MustCompile(`^dep-[0-9a-f]{16}$`)

// ErrNotSet means Setup has not created the id yet.
var ErrNotSet = errors.New("appliance id not set (run setup first)")

// Valid reports whether s has the appliance id form.
func Valid(s string) bool { return idRE.MatchString(s) }

// New returns a fresh random id (same form the sidecar used to generate).
func New() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "dep-" + hex.EncodeToString(b), nil
}

// Read returns the id stored at path.
func Read(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNotSet
		}
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if id == "" {
		return "", ErrNotSet
	}
	if !Valid(id) {
		return "", fmt.Errorf("%s: malformed appliance id", path)
	}
	return id, nil
}

// Ensure returns the id at path, creating it once. An existing id is never
// replaced: licences and support bundles are bound to it.
func Ensure(path string) (string, error) {
	id, err := Read(path)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, ErrNotSet) {
		return "", err
	}
	id, err = New()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(id + "\n"); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return id, nil
}
