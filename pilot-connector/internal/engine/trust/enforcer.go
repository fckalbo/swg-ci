package trust

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Enforcer wraps existing CA install/verify behind the ports.TrustEnforcer interface.
type Enforcer struct {
	CAPath string
	// Pin loads the appliance pin. A CA PEM from desired state is written and installed only
	// when the pinned box key signed it (F-002); without a pin it is refused.
	Pin func() (pin.Pin, error)
	// Stage records a staged CA the pinned box key signed (desired-state trust.next_ca, kind
	// swg-agent-trust-next-v1) as the pin's next CA (W2-PF15, CTO ruling 23). The pinned CA stays;
	// :8443 trusts both until a verified exchange with a leaf of the next CA promotes it. Nil:
	// such a CA is refused.
	Stage func(caPEM []byte) error
	// Unstage drops the held next CA when the appliance, in a signed order, publishes the pinned CA
	// with no next_ca (the rotation was aborted). Nil: nothing is dropped.
	Unstage func() error
	// Install adds a CA file to the OS trust store (ca.Install when nil; tests replace it).
	Install func(path string, system bool) error
	// Uninstall removes a CA from the OS trust store (ca.Uninstall when nil; tests replace it).
	Uninstall func(caPEM []byte) error
	// Verify reports whether a CA file is in the OS trust store (ca.VerifyTrusted when nil; tests
	// replace it).
	Verify func(path string) (bool, string)
}

// Remove takes out of the trust store a CA the agent installed itself (a next CA that was dropped
// or replaced, or a pinned CA that came in as a next CA). Never the bundle CA.
func (e *Enforcer) Remove(caPEM []byte) error {
	if e.Uninstall != nil {
		return e.Uninstall(caPEM)
	}
	return ca.Uninstall(caPEM)
}

// NextCAFile is where a staged next CA is written (for the trust store) until it is
// promoted or dropped. The pin, not this file, is what the control plane trusts.
const NextCAFile = "appliance-ca-next.crt"

// InterceptionCAFile is the live interception (TLS bump) CA installed in the OS/browser
// trust store when CAs are split (W4-CA / Q9). Distinct from the :8443 pin file.
const InterceptionCAFile = "interception-ca.crt"

// NextInterceptionCAFile is the staged next interception CA during dual-CA transition.
const NextInterceptionCAFile = "interception-ca-next.crt"

// NextCAPath is NextCAFile in the state directory.
func NextCAPath() string { return filepath.Join(state.Dir(), NextCAFile) }

// InterceptionCAPath is InterceptionCAFile in the state directory.
func InterceptionCAPath() string { return filepath.Join(state.Dir(), InterceptionCAFile) }

// NextInterceptionCAPath is NextInterceptionCAFile in the state directory.
func NextInterceptionCAPath() string { return filepath.Join(state.Dir(), NextInterceptionCAFile) }

func NewEnforcer(caPath string) *Enforcer {
	return &Enforcer{CAPath: caPath}
}

// FingerprintSHA256 returns colon-separated uppercase hex of the cert DER SHA-256
// (matches sidecar certificates.fingerprint_sha256_pem).
func FingerprintSHA256(pemBytes []byte) (string, error) {
	return domain.CertFingerprintSHA256(pemBytes)
}

// ObserveInterception is the fingerprint of the live interception CA this PC installed and the OS
// still trusts, "" for none. The diff installs one the appliance adds or changes later (W5 sitting).
func (e *Enforcer) ObserveInterception() string {
	path := InterceptionCAPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	fp, err := FingerprintSHA256(raw)
	if err != nil {
		return ""
	}
	verify := e.Verify
	if verify == nil {
		verify = ca.VerifyTrusted
	}
	if ok, _ := verify(path); !ok {
		return ""
	}
	return fp
}

func (e *Enforcer) Observe(ctx context.Context) (trusted bool, fingerprint string, err error) {
	_ = ctx
	_ = ca.RemoveKnownLabTestRoots()
	path := e.resolvePath()
	if path == "" {
		return false, "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, "", nil
	}
	fingerprint, _ = FingerprintSHA256(raw)
	ok, detail := ca.VerifyTrusted(path)
	_ = detail
	return ok, fingerprint, nil
}

// Apply takes the live CA order (trust.ca_cert_pem, kind swg-agent-trust-v1) and the staged CA
// order (trust.next_ca, kind swg-agent-trust-next-v1). Every refusal is returned (errors.Join).
func (e *Enforcer) Apply(ctx context.Context, trust domain.TrustPolicy) error {
	_ = ctx
	return errors.Join(e.applyLive(trust), e.applyNext(trust))
}

// applyLive: the pinned CA is written and installed as before. The held next CA (the appliance
// confirmed its rotation) is kept installed; it becomes the pinned CA on a verified :8443 leaf. Any
// other CA is refused: a signed order to trust a CA *instead* is never followed (W2-PF15).
func (e *Enforcer) applyLive(trust domain.TrustPolicy) error {
	path := e.resolvePath()
	if pem := strings.TrimSpace(trust.CACertPEM); pem != "" {
		// Nothing from the network is written or trusted before the pinned box key vouches for it.
		if err := e.verify(trust); err != nil {
			// The CA already recorded on this PC (bundle, or an earlier accepted rotation) is
			// still repaired in the trust store, as before; the refusal is what gets reported.
			if path != "" {
				_ = e.install(path)
			}
			return err
		}
		p, err := e.Pin() // verify succeeded: the pin loads
		if err != nil {
			return err
		}
		sum, err := pin.CertSHA256([]byte(pem))
		if err != nil {
			return fmt.Errorf("signed CA is not a certificate: %w", err)
		}
		switch sum {
		case p.CASHA256:
		case p.NextCASHA256():
			return e.writeNext(pem)
		default:
			if path != "" {
				_ = e.install(path)
			}
			return &pin.Refusal{Code: "ca:not_pinned", Reason: "neither the pinned CA nor the staged next CA (re-enrol this PC if the appliance CA changed)"}
		}
		path = filepath.Join(state.Dir(), "appliance-ca.crt")
		if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(pem), 0o644); err != nil {
			return err
		}
		e.CAPath = path
		_ = state.SaveCACertPath(path)
	}
	if path == "" {
		_ = ca.RemoveKnownLabTestRoots()
		return e.installInterception(trust.InterceptionCAPEM)
	}
	_ = ca.RemoveKnownLabTestRoots()
	if err := e.install(path); err != nil {
		return err
	}
	return e.installInterception(trust.InterceptionCAPEM)
}

// applyNext stages trust.next_ca when the pinned box key signed it with the next-CA kind, and
// drops the held next CA when a signed live order for the pinned CA comes without next_ca (abort).
// An answer that says nothing about the CA (the :8010 bootstrap view) changes nothing.
func (e *Enforcer) applyNext(trust domain.TrustPolicy) error {
	n := trust.NextCA
	if n != nil && strings.TrimSpace(n.CACertPEM) != "" {
		if e.Pin == nil {
			return &pin.Refusal{Code: "ca_next:no_pin", Reason: "no appliance pin"}
		}
		p, err := e.Pin()
		if err != nil {
			return &pin.Refusal{Code: "ca_next:no_pin", Reason: err.Error()}
		}
		if err := p.AcceptTrustNext(*n, pin.Counters()); err != nil {
			return err
		}
		pem := strings.TrimSpace(n.CACertPEM)
		if err := pin.CheckNextCAPEM([]byte(pem)); err != nil {
			return err
		}
		sum, err := pin.CertSHA256([]byte(pem))
		if err != nil {
			return fmt.Errorf("signed next CA is not a certificate: %w", err)
		}
		switch sum {
		case p.CASHA256:
			return e.installInterception(n.InterceptionCAPEM)
		case p.NextCASHA256():
			if err := e.writeNext(pem); err != nil {
				return err
			}
			return e.writeNextInterception(n.InterceptionCAPEM)
		}
		if err := e.stageNext(pem); err != nil {
			return err
		}
		return e.writeNextInterception(n.InterceptionCAPEM)
	}
	if e.Pin == nil || e.Unstage == nil || strings.TrimSpace(trust.CACertPEM) == "" {
		return nil
	}
	p, err := e.Pin()
	if err != nil || p.NextCAPEM == "" {
		return nil
	}
	// Same gate as live apply: old_form + freshness + counter record (F-115). VerifyTrust
	// alone would let a captured v1-only or lower-counter trust cancel a staged rotation.
	if err := p.AcceptTrust(trust, pin.Counters()); err != nil {
		return nil
	}
	if sum, err := pin.CertSHA256([]byte(strings.TrimSpace(trust.CACertPEM))); err != nil || sum != p.CASHA256 {
		return nil
	}
	if err := e.Unstage(); err != nil {
		return fmt.Errorf("drop the staged CA: %w", err)
	}
	// Counterpart of writeNextInterception: abort also drops the staged interception root.
	if err := e.dropNextInterception(); err != nil {
		return fmt.Errorf("drop the staged interception CA: %w", err)
	}
	return nil
}

// stageNext records pem as the next CA (the pin first, so a failure leaves nothing half done), then
// writes it next to the state and installs it where CAs are installed today. ca_cert_path and the
// pinned CA do not change.
func (e *Enforcer) stageNext(pem string) error {
	if e.Stage == nil {
		return &pin.Refusal{Code: "ca:no_stage", Reason: "this agent cannot stage a CA rotation"}
	}
	if err := e.Stage([]byte(pem)); err != nil {
		return fmt.Errorf("record the next CA in the appliance pin: %w", err)
	}
	return e.writeNext(pem)
}

// writeNext writes the held next CA to NextCAPath and installs it (idempotent).
func (e *Enforcer) writeNext(pem string) error {
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(NextCAPath(), []byte(pem), 0o644); err != nil {
		return err
	}
	_ = ca.RemoveKnownLabTestRoots()
	return e.install(NextCAPath())
}

// writeNextInterception writes and installs a staged interception CA (OS/browser store).
func (e *Enforcer) writeNextInterception(pem string) error {
	pem = strings.TrimSpace(pem)
	if pem == "" {
		return nil
	}
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(NextInterceptionCAPath(), []byte(pem), 0o644); err != nil {
		return err
	}
	return e.install(NextInterceptionCAPath())
}

// dropNextInterception removes the staged interception CA file and uninstalls that root from
// the OS trust store (abort path; counterpart of writeNextInterception).
func (e *Enforcer) dropNextInterception() error {
	path := NextInterceptionCAPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil
	}
	return e.Remove(raw)
}

// installInterception writes and installs the live interception CA into the OS trust store.
// Empty pem is a no-op (legacy single-CA boxes pin+install the appliance CA only).
func (e *Enforcer) installInterception(pem string) error {
	pem = strings.TrimSpace(pem)
	if pem == "" {
		return nil
	}
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	path := InterceptionCAPath()
	if err := os.WriteFile(path, []byte(pem), 0o644); err != nil {
		return err
	}
	if err := e.install(path); err != nil {
		// Not trusted: leave no file that would read as installed, so the next tick retries.
		_ = os.Remove(path)
		return err
	}
	verify := e.Verify
	if verify == nil {
		verify = ca.VerifyTrusted
	}
	if ok, _ := verify(path); !ok {
		// The store accepted the install but does not show the CA: a failed action, not a quiet one.
		_ = os.Remove(path)
		return fmt.Errorf("interception CA was installed but the OS trust store does not show it")
	}
	return nil
}

// install prefers Local Machine Root on Windows (elevated service / installer).
func (e *Enforcer) install(path string) error {
	if e.Install != nil {
		return e.Install(path, true)
	}
	return ca.Install(path, true)
}

// verify refuses a desired-state CA that the pinned appliance key did not sign (F-115 freshness).
func (e *Enforcer) verify(trust domain.TrustPolicy) error {
	if e.Pin == nil {
		return &pin.Refusal{Code: "ca:no_pin", Reason: "no appliance pin"}
	}
	p, err := e.Pin()
	if err != nil {
		return &pin.Refusal{Code: "ca:no_pin", Reason: err.Error()}
	}
	return p.AcceptTrust(trust, pin.Counters())
}

func (e *Enforcer) resolvePath() string {
	if e.CAPath != "" {
		return e.CAPath
	}
	if v := os.Getenv("PILOT_CA_CERT"); v != "" {
		return v
	}
	f, _ := state.Load()
	return f.CACertPath
}
