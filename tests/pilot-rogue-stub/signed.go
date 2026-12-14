package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"sort"
)

// The signed bytes, built exactly as pilot-connector/internal/pin/signed.go builds them (and as
// sidecar/app/pilot/software_signing.py does): Ed25519 over the canonical JSON of the fields the
// agent acts on, with a kind. signed_test.go pins the same vector as the agent's pin_test.go.
const (
	kindSoftware     = "swg-agent-software-v1"
	kindTrust        = "swg-agent-trust-v1"
	kindControlPlane = "swg-agent-control-plane-v1"
)

// softwareMessage is the signed form of one software entry: (name, version, url, sha256, args).
func softwareMessage(name, version, url, sha256Hex string, args []string) []byte {
	if args == nil {
		args = []string{}
	}
	return canonicalJSON(map[string]any{
		"kind":    kindSoftware,
		"name":    name,
		"version": version,
		"url":     url,
		"sha256":  sha256Hex,
		"args":    args,
	})
}

// trustMessage is the signed form of a desired-state CA.
func trustMessage(caCertPEM string) []byte {
	return canonicalJSON(map[string]any{"kind": kindTrust, "ca_cert_pem": caCertPEM})
}

// controlPlaneMessage is the signed form of a control_plane_url retarget.
func controlPlaneMessage(controlPlaneURL string) []byte {
	return canonicalJSON(map[string]any{"kind": kindControlPlane, "control_plane_url": controlPlaneURL})
}

// signB64 is the base64 signature the sidecar attaches to msg.
func signB64(key ed25519.PrivateKey, msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))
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
