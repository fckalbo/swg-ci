//go:build linux

package ca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// systemStore is one distro family's system trust store. Only Debian/Ubuntu (update-ca-certificates)
// is written today. Another family (p11-kit `trust anchor` / update-ca-trust on Fedora/RHEL) is a
// new implementation of this interface and one more case in detectSystemStore; nothing else changes.
type systemStore interface {
	// Name says which store it is, for details and reports.
	Name() string
	// AnchorDir is where the store reads locally added CAs (real path).
	AnchorDir() string
	// Refresh rebuilds the extracted bundle after anchor files were added or removed.
	Refresh(ctx context.Context) error
}

const (
	debianTool      = "/usr/sbin/update-ca-certificates"
	debianAnchorDir = "/usr/local/share/ca-certificates"
	debianBundle    = "/etc/ssl/certs/ca-certificates.crt"
)

type debianStore struct{}

func (debianStore) Name() string      { return "update-ca-certificates" }
func (debianStore) AnchorDir() string { return debianAnchorDir }

// Refresh runs update-ca-certificates. It rebuilds ca-certificates.crt from every source each run,
// so a removed anchor file leaves the bundle too; --fresh is not used, it would also drop links in
// /etc/ssl/certs that other tools made.
func (debianStore) Refresh(ctx context.Context) error {
	_, err := host.Run(ctx, debianTool)
	return err
}

// detectSystemStore returns the store this Linux has, or nil when the agent cannot change it.
func detectSystemStore() systemStore {
	if exists(sysPath(debianTool)) && exists(sysPath(filepath.Dir(debianBundle))) {
		return debianStore{}
	}
	return nil
}

// anchorFile is the agent's own file in the store's anchor folder for the CA with this SHA-256 (real path).
func anchorFile(s systemStore, sum string) string {
	return filepath.Join(s.AnchorDir(), caFileName(sum))
}

// systemBundles are the extracted system trust stores, read only: Debian/Ubuntu, then Fedora/RHEL.
// The first one present is the store.
var systemBundles = []string{
	debianBundle,
	"/etc/pki/tls/certs/ca-bundle.crt",
}

// systemHolds reports whether the system trust store (its extracted bundle) holds this exact
// certificate, compared by DER bytes, never by name.
func systemHolds(der []byte) (bool, string) {
	for _, bundle := range systemBundles {
		if _, err := os.Stat(sysPath(bundle)); err != nil {
			continue
		}
		if fileHoldsDER(sysPath(bundle), der) {
			return true, "system trust store (" + bundle + ")"
		}
		return false, "not in the system trust store (" + bundle + ")"
	}
	return false, "no system trust store found (" + strings.Join(systemBundles, ", ") + ")"
}

// addSystemAnchor writes the CA as the agent's own anchor file and rebuilds the bundle when the
// file changed or the bundle does not hold the CA yet: update-ca-certificates does not run every tick.
func addSystemAnchor(ctx context.Context, s systemStore, sum string, der []byte) error {
	if err := os.MkdirAll(sysPath(s.AnchorDir()), 0o755); err != nil {
		return err
	}
	wrote, err := writeCertIfDifferent(sysPath(anchorFile(s, sum)), der)
	if err != nil {
		return err
	}
	if !wrote {
		if ok, _ := systemHolds(der); ok {
			return nil
		}
	}
	return s.Refresh(ctx)
}
