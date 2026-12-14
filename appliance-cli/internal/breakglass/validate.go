package breakglass

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	maxWindow   = 72 * time.Hour
	clockSkew   = 5 * time.Minute
	minNonceLen = 16
)

// RefusalReason is returned from install validation for audit lines.
type RefusalReason string

func (r RefusalReason) Error() string { return string(r) }

const (
	RefuseBadSignature      RefusalReason = "bad-signature"
	RefuseNoVendorKey       RefusalReason = "no-vendor-key"
	RefuseWrongAppliance    RefusalReason = "wrong-appliance-id"
	RefuseExpired           RefusalReason = "expired"
	RefuseNotYetValid       RefusalReason = "not-yet-valid"
	RefuseWindowTooLong     RefusalReason = "window-too-long"
	RefuseReplayedNonce     RefusalReason = "replayed-nonce"
	RefuseBadSupportKey     RefusalReason = "non-ed25519-support-key"
	RefuseBadBundleVersion  RefusalReason = "bad-bundle-version"
	RefuseMissingField      RefusalReason = "missing-field"
	RefuseActiveBundle      RefusalReason = "active-bundle-exists"
	RefuseApplianceIDNotSet RefusalReason = "appliance-id-not-set"
)

// ValidateBundleFields checks structural fields without crypto or clock.
func ValidateBundleFields(b *Bundle) error {
	if b.Version != BundleVersion {
		return RefuseBadBundleVersion
	}
	if strings.TrimSpace(b.ApplianceID) == "" || strings.TrimSpace(b.CaseID) == "" {
		return RefuseMissingField
	}
	if strings.TrimSpace(b.Nonce) == "" || len(b.Nonce) < minNonceLen {
		return RefuseMissingField
	}
	if strings.TrimSpace(b.SupportPubkey) == "" {
		return RefuseMissingField
	}
	if _, err := parseSupportSSHKey(b.SupportPubkey); err != nil {
		return RefuseBadSupportKey
	}
	nb, err := time.Parse(time.RFC3339, b.NotBefore)
	if err != nil {
		return RefuseMissingField
	}
	na, err := time.Parse(time.RFC3339, b.NotAfter)
	if err != nil {
		return RefuseMissingField
	}
	if !na.After(nb) {
		return RefuseMissingField
	}
	if na.Sub(nb) > maxWindow {
		return RefuseWindowTooLong
	}
	if _, err := time.Parse(time.RFC3339, b.IssuedAt); err != nil {
		return RefuseMissingField
	}
	_ = nb
	return nil
}

// ValidateWindowForNow applies clock skew rules at install time.
func ValidateWindowForNow(b *Bundle, now time.Time) error {
	nb, _ := time.Parse(time.RFC3339, b.NotBefore)
	na, _ := time.Parse(time.RFC3339, b.NotAfter)
	if now.After(na) {
		return RefuseExpired
	}
	if now.Before(nb.Add(-clockSkew)) {
		return RefuseNotYetValid
	}
	if na.Sub(nb) > maxWindow {
		return RefuseWindowTooLong
	}
	return nil
}

// parseSupportSSHKey accepts one line ssh-ed25519 AAAA... [comment].
func parseSupportSSHKey(line string) (ssh.PublicKey, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("empty")
	}
	// Strip authorized_keys options prefix if someone pasted a full line.
	if strings.Contains(line, "ssh-ed25519 ") {
		parts := strings.Fields(line)
		for i, p := range parts {
			if p == "ssh-ed25519" && i+1 < len(parts) {
				line = "ssh-ed25519 " + parts[i+1]
				if i+2 < len(parts) {
					line += " " + strings.Join(parts[i+2:], " ")
				}
				break
			}
		}
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, err
	}
	if pub.Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("key type %s", pub.Type())
	}
	return pub, nil
}

// AuthorizedKeysLine builds the openssh line for amastan-support.
func AuthorizedKeysLine(b *Bundle) (string, error) {
	pub, err := parseSupportSSHKey(b.SupportPubkey)
	if err != nil {
		return "", err
	}
	na, err := time.Parse(time.RFC3339, b.NotAfter)
	if err != nil {
		return "", err
	}
	// sshd(8) AUTHORIZED_KEYS: expiry-time=YYYYMMDD[HHMM[SS]][Z] (UTC when suffixed Z).
	exp := na.UTC().Format("20060102150405") + "Z"
	marshaled := string(ssh.MarshalAuthorizedKey(pub))
	marshaled = strings.TrimSpace(marshaled)
	// restrict turns off forwarding, agent, X11 and ~/.ssh/rc; pty is turned back
	// on because the support session is interactive.
	return fmt.Sprintf("restrict,pty,expiry-time=\"%s\" %s", exp, marshaled), nil
}

// ParseSupportSSHKey is exported for callers that must match appliance validation (issue tool tests).
func ParseSupportSSHKey(line string) (ssh.PublicKey, error) {
	return parseSupportSSHKey(line)
}
