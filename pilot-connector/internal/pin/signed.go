package pin

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Signed objects. Each signature is Ed25519 by the box key over the canonical JSON of exactly the
// fields the agent acts on, with a kind so one signature cannot stand for another object. The
// sidecar side is sidecar/app/pilot/software_signing.py; both sides pin the same test vector.
//
// F-115 upgrade path: LEGACY signatures stay under v1 kinds in field "signature" (PF11 / W2-Q
// bytes unchanged). The fresh form is a SECOND signature in "signature_v2" under v2 kinds that
// also cover counter and issued_at (control-plane also host:port — F-130). A v1 signature can
// never verify as v2 or the reverse. Once a kind has accepted a v2 entry, a v1-only entry is
// refused (no format downgrade).
//
// W7 row 14: software rows also have an OS-bound form, kind swg-agent-software-v3 in field
// signature_v3, covering the v2 fields plus os, format and arch. The verifier builds it with its
// OWN platform (never the wire fields), so a row for one OS or architecture never verifies on
// another. Linux accepts only this form; Windows refuses the older forms once it has accepted it.
const (
	KindSoftware     = "swg-agent-software-v1"
	KindTrust        = "swg-agent-trust-v1"
	KindControlPlane = "swg-agent-control-plane-v1"
	KindTrustNext    = "swg-agent-trust-next-v1"

	KindSoftwareV2     = "swg-agent-software-v2"
	KindTrustV2        = "swg-agent-trust-v2"
	KindTrustNextV2    = "swg-agent-trust-next-v2"
	KindControlPlaneV2 = "swg-agent-control-plane-v2"

	KindSoftwareV3 = "swg-agent-software-v3"
)

// Platform is what an agent installs: its OS, installer format and CPU architecture.
type Platform struct {
	OS, Format, Arch string
}

// SoftwareMessage is the legacy signed form (v1 kind, no counter) — field signature.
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

// SoftwareMessageV2 is the fresh signed form (v2 kind + counter/issued_at) — field signature_v2.
func SoftwareMessageV2(pkg domain.SoftwareBrowser) []byte {
	args := pkg.Args
	if args == nil {
		args = []string{}
	}
	return canonicalJSON(map[string]any{
		"kind":      KindSoftwareV2,
		"name":      pkg.ID,
		"version":   pkg.Version,
		"url":       pkg.URL,
		"sha256":    pkg.SHA256,
		"args":      args,
		"counter":   pkg.Counter,
		"issued_at": strings.TrimSpace(pkg.IssuedAt),
	})
}

// SoftwareMessageV3 is the OS-bound form for plat, the verifier's own platform — field signature_v3.
func SoftwareMessageV3(pkg domain.SoftwareBrowser, plat Platform) []byte {
	args := pkg.Args
	if args == nil {
		args = []string{}
	}
	return canonicalJSON(map[string]any{
		"kind":      KindSoftwareV3,
		"name":      pkg.ID,
		"version":   pkg.Version,
		"url":       pkg.URL,
		"sha256":    pkg.SHA256,
		"args":      args,
		"counter":   pkg.Counter,
		"issued_at": strings.TrimSpace(pkg.IssuedAt),
		"os":        plat.OS,
		"format":    plat.Format,
		"arch":      plat.Arch,
	})
}

// TrustMessage is the legacy signed form of a desired-state CA (v1 kind).
func TrustMessage(caCertPEM string, interceptionCAPEM string) []byte {
	obj := map[string]any{"kind": KindTrust, "ca_cert_pem": caCertPEM}
	if inter := strings.TrimSpace(interceptionCAPEM); inter != "" {
		obj["interception_ca_pem"] = inter
	}
	return canonicalJSON(obj)
}

// TrustMessageV2 is the fresh trust form (v2 kind + counter/issued_at).
func TrustMessageV2(caCertPEM string, interceptionCAPEM string, fresh Freshness) []byte {
	obj := map[string]any{
		"kind":        KindTrustV2,
		"ca_cert_pem": caCertPEM,
		"counter":     fresh.Counter,
		"issued_at":   strings.TrimSpace(fresh.IssuedAt),
	}
	if inter := strings.TrimSpace(interceptionCAPEM); inter != "" {
		obj["interception_ca_pem"] = inter
	}
	return canonicalJSON(obj)
}

// TrustNextMessage is the legacy signed form of a staged CA (v1 kind).
func TrustNextMessage(caCertPEM string, interceptionCAPEM string) []byte {
	obj := map[string]any{"kind": KindTrustNext, "ca_cert_pem": caCertPEM}
	if inter := strings.TrimSpace(interceptionCAPEM); inter != "" {
		obj["interception_ca_pem"] = inter
	}
	return canonicalJSON(obj)
}

// TrustNextMessageV2 is the fresh next-CA form (v2 kind + counter/issued_at).
func TrustNextMessageV2(caCertPEM string, interceptionCAPEM string, fresh Freshness) []byte {
	obj := map[string]any{
		"kind":        KindTrustNextV2,
		"ca_cert_pem": caCertPEM,
		"counter":     fresh.Counter,
		"issued_at":   strings.TrimSpace(fresh.IssuedAt),
	}
	if inter := strings.TrimSpace(interceptionCAPEM); inter != "" {
		obj["interception_ca_pem"] = inter
	}
	return canonicalJSON(obj)
}

// ControlPlaneMessage is the legacy signed form of a control_plane_url retarget (v1 kind).
func ControlPlaneMessage(controlPlaneURL string) []byte {
	return canonicalJSON(map[string]any{"kind": KindControlPlane, "control_plane_url": controlPlaneURL})
}

// ControlPlaneMessageV2 covers counter, issued_at, host, and port (F-115 + F-130).
func ControlPlaneMessageV2(controlPlaneURL string, fresh Freshness) []byte {
	host, port, err := HostPort(controlPlaneURL)
	if err != nil {
		host, port = "", ""
	}
	return canonicalJSON(map[string]any{
		"kind":              KindControlPlaneV2,
		"control_plane_url": controlPlaneURL,
		"host":              host,
		"port":              port,
		"counter":           fresh.Counter,
		"issued_at":         strings.TrimSpace(fresh.IssuedAt),
	})
}

// HostPort returns the lowercase host and decimal port from a control-plane URL (F-130).
func HostPort(raw string) (host, port string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", fmt.Errorf("url")
	}
	host = strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", "", fmt.Errorf("host")
	}
	port = u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host, port, nil
}

// VerifySoftware refuses an entry the pinned box key did not sign.
// When SignatureV2 is present it verifies the v2 form; otherwise the legacy signature.
func (p Pin) VerifySoftware(pkg domain.SoftwareBrowser) error {
	code := "software:" + strings.ToLower(strings.TrimSpace(pkg.ID))
	if strings.TrimSpace(pkg.SignatureV2) != "" {
		return p.verify(code, SoftwareMessageV2(pkg), pkg.SignatureV2)
	}
	return p.verify(code, SoftwareMessage(pkg), pkg.Signature)
}

// VerifySoftwareFor refuses, without recording anything, a row that is not for plat or that the
// pinned box key did not sign in a form this agent accepts. legacy: whether the v1/v2 forms are
// still accepted (Windows until it has accepted an OS-bound row; never on Linux).
func (p Pin) VerifySoftwareFor(pkg domain.SoftwareBrowser, plat Platform, legacy bool, store *CounterStore) error {
	code := "software:" + strings.ToLower(strings.TrimSpace(pkg.ID))
	for _, f := range []struct{ name, wire, own string }{
		{"wrong_os", pkg.OS, plat.OS}, {"wrong_format", pkg.Format, plat.Format}, {"wrong_arch", pkg.Arch, plat.Arch},
	} {
		if w := strings.ToLower(strings.TrimSpace(f.wire)); w != "" && w != f.own {
			return &Refusal{Code: code + ":" + f.name, Reason: fmt.Sprintf("the row is for %q, this agent is %q", w, f.own)}
		}
	}
	if strings.TrimSpace(pkg.SignatureV3) != "" {
		return p.verify(code, SoftwareMessageV3(pkg, plat), pkg.SignatureV3)
	}
	if strings.TrimSpace(pkg.Signature) == "" && strings.TrimSpace(pkg.SignatureV2) == "" {
		return p.verify(code, nil, "") // unsigned
	}
	if !legacy || (store != nil && store.Last(KindSoftwareV3) > 0) {
		return &Refusal{Code: code + ":old_form", Reason: "a row without the OS-bound signature is refused"}
	}
	return p.VerifySoftware(pkg)
}

// AcceptSoftwareFor is VerifySoftwareFor plus F-115 freshness under the form that verified, and
// records the counter.
func (p Pin) AcceptSoftwareFor(pkg domain.SoftwareBrowser, plat Platform, legacy bool, store *CounterStore) error {
	if err := p.VerifySoftwareFor(pkg, plat, legacy, store); err != nil {
		return err
	}
	if strings.TrimSpace(pkg.SignatureV3) == "" {
		return p.AcceptSoftware(pkg, store)
	}
	code := "software:" + strings.ToLower(strings.TrimSpace(pkg.ID))
	if pkg.Counter <= 0 { // the OS-bound form always carries a counter
		return &Refusal{Code: code + ":stale_counter", Reason: "OS-bound row without a counter"}
	}
	return acceptFresh(KindSoftwareV3, code, Freshness{Counter: pkg.Counter, IssuedAt: pkg.IssuedAt}, store)
}

// VerifyTrust refuses a desired-state CA the pinned box key did not sign.
func (p Pin) VerifyTrust(t domain.TrustPolicy) error {
	if strings.TrimSpace(t.SignatureV2) != "" {
		fresh := Freshness{Counter: t.Counter, IssuedAt: t.IssuedAt}
		return p.verify("ca", TrustMessageV2(t.CACertPEM, t.InterceptionCAPEM, fresh), t.SignatureV2)
	}
	return p.verify("ca", TrustMessage(t.CACertPEM, t.InterceptionCAPEM), t.Signature)
}

// VerifyTrustNext refuses a staged CA the pinned box key did not sign with the next-CA kind.
func (p Pin) VerifyTrustNext(n domain.NextCAPolicy) error {
	if strings.TrimSpace(n.SignatureV2) != "" {
		fresh := Freshness{Counter: n.Counter, IssuedAt: n.IssuedAt}
		return p.verify("ca_next", TrustNextMessageV2(n.CACertPEM, n.InterceptionCAPEM, fresh), n.SignatureV2)
	}
	return p.verify("ca_next", TrustNextMessage(n.CACertPEM, n.InterceptionCAPEM), n.Signature)
}

// VerifyControlPlaneURL refuses a control-plane retarget the pinned box key did not sign.
// When sigV2 is non-empty, host and port inside the v2 message must match the URL (F-130).
func (p Pin) VerifyControlPlaneURL(url, sigB64, sigV2B64 string, fresh ...Freshness) error {
	url = strings.TrimSpace(url)
	if url == "" {
		return nil
	}
	var f Freshness
	if len(fresh) > 0 {
		f = fresh[0]
	}
	if strings.TrimSpace(sigV2B64) != "" {
		if _, _, err := HostPort(url); err != nil {
			return &Refusal{Code: "control_plane:bad_url", Reason: err.Error()}
		}
		if err := p.verify("control_plane", ControlPlaneMessageV2(url, f), sigV2B64); err != nil {
			return err
		}
		return nil
	}
	return p.verify("control_plane", ControlPlaneMessage(url), sigB64)
}

// AcceptSoftware verifies the signature and F-115 freshness, then records the counter.
func (p Pin) AcceptSoftware(pkg domain.SoftwareBrowser, store *CounterStore) error {
	code := "software:" + strings.ToLower(strings.TrimSpace(pkg.ID))
	hasV2 := strings.TrimSpace(pkg.SignatureV2) != ""
	var last int64
	if store != nil {
		last = store.Last(KindSoftwareV2)
	}
	if !hasV2 {
		if last > 0 {
			return &Refusal{Code: code + ":old_form", Reason: "legacy signature refused after new signing form"}
		}
		return p.VerifySoftware(pkg)
	}
	if err := p.VerifySoftware(pkg); err != nil {
		return err
	}
	return acceptFresh(KindSoftwareV2, code, Freshness{Counter: pkg.Counter, IssuedAt: pkg.IssuedAt}, store)
}

// AcceptTrust verifies the signature and F-115 freshness, then records the counter.
func (p Pin) AcceptTrust(t domain.TrustPolicy, store *CounterStore) error {
	hasV2 := strings.TrimSpace(t.SignatureV2) != ""
	var last int64
	if store != nil {
		last = store.Last(KindTrustV2)
	}
	if !hasV2 {
		if last > 0 {
			return &Refusal{Code: "ca:old_form", Reason: "legacy signature refused after new signing form"}
		}
		return p.VerifyTrust(t)
	}
	if err := p.VerifyTrust(t); err != nil {
		return err
	}
	return acceptFresh(KindTrustV2, "ca", Freshness{Counter: t.Counter, IssuedAt: t.IssuedAt}, store)
}

// AcceptTrustNext verifies the signature and F-115 freshness, then records the counter.
func (p Pin) AcceptTrustNext(n domain.NextCAPolicy, store *CounterStore) error {
	hasV2 := strings.TrimSpace(n.SignatureV2) != ""
	var last int64
	if store != nil {
		last = store.Last(KindTrustNextV2)
	}
	if !hasV2 {
		if last > 0 {
			return &Refusal{Code: "ca_next:old_form", Reason: "legacy signature refused after new signing form"}
		}
		return p.VerifyTrustNext(n)
	}
	if err := p.VerifyTrustNext(n); err != nil {
		return err
	}
	return acceptFresh(KindTrustNextV2, "ca_next", Freshness{Counter: n.Counter, IssuedAt: n.IssuedAt}, store)
}

// AcceptControlPlaneURL verifies the signature (with host:port binding when v2), F-115
// freshness, then records the counter.
func (p Pin) AcceptControlPlaneURL(url, sigB64, sigV2B64 string, fresh Freshness, store *CounterStore) error {
	hasV2 := strings.TrimSpace(sigV2B64) != ""
	var last int64
	if store != nil {
		last = store.Last(KindControlPlaneV2)
	}
	if !hasV2 {
		if last > 0 {
			return &Refusal{Code: "control_plane:old_form", Reason: "legacy signature refused after new signing form"}
		}
		return p.VerifyControlPlaneURL(url, sigB64, "", fresh)
	}
	if err := p.VerifyControlPlaneURL(url, sigB64, sigV2B64, fresh); err != nil {
		return err
	}
	return acceptFresh(KindControlPlaneV2, "control_plane", fresh, store)
}

func acceptFresh(kind, codePrefix string, fresh Freshness, store *CounterStore) error {
	var last int64
	if store != nil {
		last = store.Last(kind)
	}
	if err := CheckFreshness(kind, fresh, last); err != nil {
		switch err.(type) {
		case *ErrOldForm:
			return &Refusal{Code: codePrefix + ":old_form", Reason: "legacy signature refused after new signing form"}
		case *ErrStaleCounter:
			return &Refusal{Code: codePrefix + ":stale_counter", Reason: err.Error()}
		case *ErrBadIssuedAt:
			return &Refusal{Code: codePrefix + ":bad_issued_at", Reason: "missing or invalid issued_at"}
		default:
			return err
		}
	}
	if store != nil && fresh.Counter > 0 {
		if err := store.Accept(kind, fresh.Counter); err != nil {
			return &Refusal{Code: codePrefix + ":stale_counter", Reason: err.Error()}
		}
	}
	return nil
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

// canonicalJSON writes a flat object of string / []string / int64 values exactly as Python's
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
		case int64:
			b.WriteString(strconv.FormatInt(v, 10))
		case int:
			b.WriteString(strconv.FormatInt(int64(v), 10))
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
