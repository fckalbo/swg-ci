//go:build linux

package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// installLinux puts the CA into every machine-wide target the Linux agent trusts CAs in and reads
// them back (W7-LINUX L3): nil only when the system store and every installed Firefox hold this
// exact certificate.
//
//   - System store (Debian/Ubuntu): the agent's own anchor file amastan-ca-<sha256>.crt in
//     /usr/local/share/ca-certificates, update-ca-certificates, then the bundle is read back. Other
//     families are refused as ca:unsupported_os (room for them behind systemStore).
//   - Firefox (deb and snap): Certificates.Install in each installed Firefox's policies.json.
//   - Chrome/Chromium: per-user NSS, done by the session helper from CurrentNSSOrder. That step is
//     not the service's, so it does not fail the install: the shared enforcer stops at the first
//     install error, and an error here would keep the interception CA and the staged next
//     interception CA out of the system store and Firefox too. ca_ok (verifyTrusted) stays false,
//     naming the uid, until every signed-in desktop user's helper reports the CA.
//
// Every CA has its own file and NSS nickname by its SHA-256, so the appliance, next, interception
// and next interception CAs never overwrite each other (the Windows Root store is keyed by
// thumbprint the same way), and the trust manifest records each change before it is made. The
// Amastan Appliance CA and the legacy Pilot CA are handled alike: nothing here goes by name. It
// used to copy the CA under $HOME, run sudo, import into the caller's own NSS database and run
// p11-kit `trust anchor`; those writes are gone: nothing the manifest does not list is written.
func installLinux(caPath string, system bool) error {
	fmt.Printf("==> Installing pilot CA from %s\n", caPath)
	if !system {
		if ok, _ := verifyTrusted(caPath); ok {
			return nil
		}
		_, detail := verifyTrusted(caPath)
		return fmt.Errorf("the CA is not trusted everywhere (%s); without --system nothing is changed: run install-ca --system as root", detail)
	}
	c, err := readCertFile(caPath)
	if err != nil {
		return fmt.Errorf("CA file %s: %w", caPath, err)
	}
	if !c.IsCA || !c.BasicConstraintsValid {
		return fmt.Errorf("%s is not a CA certificate: not added to any trust store", caPath)
	}
	store := detectSystemStore()
	if store == nil {
		_, detail := systemHolds(c.Raw)
		return &pin.Refusal{
			Code:   "ca:unsupported_os",
			Reason: "this Linux has no update-ca-certificates the agent can use; the CA is " + detail,
		}
	}
	if host.Euid() != 0 {
		return errors.New("changing the system trust store needs root: run it as root (sudo)")
	}

	trustMu.Lock()
	err = addEverywhere(context.Background(), store, c, roleOf(caPath))
	trustMu.Unlock()
	if err != nil {
		return err
	}

	ok, detail := verifyTrusted(caPath)
	if ok {
		fmt.Println("OK: " + detail)
		return nil
	}
	sysOK, sys := systemHolds(c.Raw)
	ffOK, ff := firefoxHolds(c.Raw)
	if sysOK && ffOK {
		parts := []string{sys}
		if ff != "" {
			parts = append(parts, ff)
		}
		fmt.Println("OK machine-wide: " + strings.Join(parts, "; "))
		fmt.Println("NOT YET (ca_ok stays false): " + detail)
		return nil
	}
	return fmt.Errorf("the CA is not trusted after install: %s", detail)
}

// addEverywhere records the CA in the trust manifest first, then writes it to the system store and
// to every installed Firefox's policy. Caller holds trustMu.
func addEverywhere(ctx context.Context, store systemStore, c *x509.Certificate, role string) error {
	m, err := loadManifest()
	if err != nil {
		return fmt.Errorf("not added: %w", err)
	}
	e := m.recordCA(c, role)
	e.System = anchorFile(store, e.SHA256)
	if err := m.save(); err != nil {
		return fmt.Errorf("not added: the trust manifest cannot be written: %w", err)
	}
	if err := addSystemAnchor(ctx, store, e.SHA256, c.Raw); err != nil {
		return fmt.Errorf("system trust store (%s): %w", store.Name(), err)
	}
	var errs []error
	for _, t := range firefoxTargets() {
		if err := addFirefox(m, e, t, c.Raw); err != nil {
			errs = append(errs, fmt.Errorf("Firefox policy %s: %w", t.policies, err))
		}
	}
	return errors.Join(errs...)
}
