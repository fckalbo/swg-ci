package update

// The sidecar verifies a licence signature over the canonical JSON of the parsed payload
// (sidecar/app/licensing/verify.py _canonical_payload_bytes: json.dumps(payload, sort_keys=True,
// separators=(",", ":")), ensure_ascii on), not over the raw payload segment. The vendor tool
// (tools/vendor-licensing/amastan_license.py) signs exactly those canonical bytes and puts them in
// the token. The host probe must never accept a token the sidecar rejects, so it requires the raw
// payload to BE that canonical form, byte for byte, and verifies the signature over it. Anything the
// Go side cannot reproduce exactly (a non-integer number, "-0") is refused rather than guessed.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"unicode/utf16"
)

var jsonIntegerRE = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// canonicalLicencePayload parses raw as one JSON object and returns Python's canonical encoding of it.
func canonicalLicencePayload(raw []byte) ([]byte, map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, nil, fmt.Errorf("payload is not JSON: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("payload is not a JSON object")
	}
	var buf bytes.Buffer
	if err := writeCanonicalJSON(&buf, obj); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), obj, nil
}

func writeCanonicalJSON(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		s := x.String()
		// Python prints an int as written (except -0 -> 0); a float through repr(), which is not
		// reproduced here: refuse it.
		if !jsonIntegerRE.MatchString(s) || s == "-0" {
			return fmt.Errorf("payload number %q is not a plain integer", s)
		}
		buf.WriteString(s)
	case string:
		writePythonASCIIString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalJSON(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys) // UTF-8 byte order == code point order == Python sort_keys
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writePythonASCIIString(buf, k)
			buf.WriteByte(':')
			if err := writeCanonicalJSON(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("payload value of type %T", v)
	}
	return nil
}

// writePythonASCIIString matches json.dumps(ensure_ascii=True): printable ASCII (space..~) as is,
// except " and \; \b \f \n \r \t short escapes; everything else \uXXXX in lowercase hex, with a
// UTF-16 surrogate pair above U+FFFF.
func writePythonASCIIString(buf *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	u4 := func(r rune) {
		buf.WriteString(`\u`)
		buf.WriteByte(hex[(r>>12)&0xf])
		buf.WriteByte(hex[(r>>8)&0xf])
		buf.WriteByte(hex[(r>>4)&0xf])
		buf.WriteByte(hex[r&0xf])
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			buf.WriteString(`\"`)
		case r == '\\':
			buf.WriteString(`\\`)
		case r == '\b':
			buf.WriteString(`\b`)
		case r == '\f':
			buf.WriteString(`\f`)
		case r == '\n':
			buf.WriteString(`\n`)
		case r == '\r':
			buf.WriteString(`\r`)
		case r == '\t':
			buf.WriteString(`\t`)
		case r >= 0x20 && r <= 0x7e:
			buf.WriteByte(byte(r))
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			u4(hi)
			u4(lo)
		default:
			u4(r)
		}
	}
	buf.WriteByte('"')
}
