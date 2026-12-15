package pin

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"sort"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Signed objects. Each signature is Ed25519 by the box key over the canonical JSON of exactly the
// fields the agent acts on, with a kind so one signature cannot stand for another object. The
// sidecar side is sidecar/app/pilot/software_signing.py; both sides pin the same test vector.
const (
	KindSoftware     = "swg-agent-software-v1"
	KindTrust        = "swg-agent-trust-v1"
	KindControlPlane = "swg-agent-control-plane-v1"

	// KindTrustNext: a CA staged for a rotation, to trust in addition to the pinned one (W2-PF11).
	KindTrustNext = "swg-agent-trust-next-v1"
)

// SoftwareMessage is the signed form of one software entry: (name, version, url, sha256, args).
func SoftwareMessage(pkg domain.SoftwareBrowser) []byte {
	args := pkg.Args
	if args == nil {
		args = []string{}
	}
	return canonicalJSON(map[string]any{
		"kind":    KindSoftware,
		"name":    pkg.ID,
		"version": pkg.Version,
		"url":     pkg.URL,
		"sha256":  pkg.SHA256,
		"args":    args,
	})
}

// TrustMessage is the signed form of a desired-state CA. When interceptionCAPEM is
// non-empty (W4-CA split), it is included so the OS/browser CA is covered by the same
// signature; legacy single-CA boxes omit it and keep the PF11 vector bytes.
func TrustMessage(caCertPEM string, interceptionCAPEM ...string) []byte {
	obj := map[string]any{"kind": KindTrust, "ca_cert_pem": caCertPEM}
	if len(interceptionCAPEM) > 0 {
		if inter := strings.TrimSpace(interceptionCAPEM[0]); inter != "" {
			obj["interception_ca_pem"] = inter
		}
	}
	return canonicalJSON(obj)
}

// TrustNextMessage is the signed form of a staged CA (desired-state trust.next_ca).
// Optional interceptionCAPEM extends the same swg-agent-trust-next-v1 channel (W4-CA).
func TrustNextMessage(caCertPEM string, interceptionCAPEM ...string) []byte {
	obj := map[string]any{"kind": KindTrustNext, "ca_cert_pem": caCertPEM}
	if len(interceptionCAPEM) > 0 {
		if inter := strings.TrimSpace(interceptionCAPEM[0]); inter != "" {
			obj["interception_ca_pem"] = inter
		}
	}
	return canonicalJSON(obj)
}

// ControlPlaneMessage is the signed form of a control_plane_url retarget.
func ControlPlaneMessage(controlPlaneURL string) []byte {
	return canonicalJSON(map[string]any{"kind": KindControlPlane, "control_plane_url": controlPlaneURL})
}

// VerifySoftware refuses an entry the pinned box key did not sign, exactly as received.
func (p Pin) VerifySoftware(pkg domain.SoftwareBrowser) error {
	code := "software:" + strings.ToLower(strings.TrimSpace(pkg.ID))
	return p.verify(code, SoftwareMessage(pkg), pkg.Signature)
}

// VerifyTrust refuses a desired-state CA the pinned box key did not sign.
func (p Pin) VerifyTrust(t domain.TrustPolicy) error {
	return p.verify("ca", TrustMessage(t.CACertPEM, t.InterceptionCAPEM), t.Signature)
}

// VerifyTrustNext refuses a staged CA the pinned box key did not sign with the next-CA kind,
// exactly as received. Refusal codes "ca_next:…".
func (p Pin) VerifyTrustNext(n domain.NextCAPolicy) error {
	return p.verify("ca_next", TrustNextMessage(n.CACertPEM, n.InterceptionCAPEM), n.Signature)
}

// VerifyControlPlaneURL refuses a control-plane retarget the pinned box key did not sign.
func (p Pin) VerifyControlPlaneURL(url, sigB64 string) error {
	url = strings.TrimSpace(url)
	if url == "" {
		return nil
	}
	return p.verify("control_plane", ControlPlaneMessage(url), sigB64)
}

func (p Pin) verify(code string, msg []byte, sigB64 string) error {
	if strings.TrimSpace(sigB64) == "" {
		return &Refusal{Code: code + ":unsigned", Reason: "no box-key signature"}
	}
	pub, err := p.publicKey()
	if err != nil {
		return &Refusal{Code: code + ":no_pin", Reason: err.Error()}
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
		return &Refusal{Code: code + ":bad_signature", Reason: "not signed by the pinned appliance key"}
	}
	return nil
}

// canonicalJSON writes a flat object of string / []string values exactly as Python's
// json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) does.
func canonicalJSON(obj map[string]any) []byte {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		writeString(&b, k)
		b.WriteByte(':')
		switch v := obj[k].(type) {
		case string:
			writeString(&b, v)
		case []string:
			b.WriteByte('[')
			for j, s := range v {
				if j > 0 {
					b.WriteByte(',')
				}
				writeString(&b, s)
			}
			b.WriteByte(']')
		default:
			panic(fmt.Sprintf("canonicalJSON: unsupported %T", v))
		}
	}
	b.WriteByte('}')
	return b.Bytes()
}

// writeString escapes like CPython's encode_basestring_ascii: printable ASCII as is, the short
// escapes for " \ \b \f \n \r \t, everything else as lowercase \uXXXX (surrogate pairs above U+FFFF).
func writeString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			switch {
			case r >= 0x20 && r <= 0x7e:
				b.WriteByte(byte(r))
			case r < 0x10000:
				fmt.Fprintf(b, `\u%04x`, r)
			default:
				r -= 0x10000
				fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800|((r>>10)&0x3ff), 0xdc00|(r&0x3ff))
			}
		}
	}
	b.WriteByte('"')
}
