package tlsbump

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// MaxProxyV1Len is the longest legal PROXY protocol v1 line, CRLF included.
const MaxProxyV1Len = 107

const proxyV1Prefix = "PROXY "

// ErrNoProxyHeader means the connection did not start with "PROXY ".
var ErrNoProxyHeader = errors.New("missing PROXY protocol v1 header")

// ProxyHeader is a parsed PROXY protocol v1 line.
type ProxyHeader struct {
	Src netip.AddrPort
	Dst netip.AddrPort
}

// ReadProxyV1 reads exactly one PROXY protocol v1 line from r, one byte at a
// time so that nothing past the CRLF (the TLS ClientHello) is consumed. It
// fails as soon as the stream cannot be a v1 header.
func ReadProxyV1(r io.Reader) (ProxyHeader, error) {
	var buf [MaxProxyV1Len]byte
	n := 0
	for {
		if n == MaxProxyV1Len {
			return ProxyHeader{}, fmt.Errorf("PROXY header longer than %d bytes", MaxProxyV1Len)
		}
		if _, err := io.ReadFull(r, buf[n:n+1]); err != nil {
			if n == 0 && errors.Is(err, io.EOF) {
				return ProxyHeader{}, ErrNoProxyHeader
			}
			return ProxyHeader{}, fmt.Errorf("reading PROXY header: %w", err)
		}
		b := buf[n]
		n++
		if n <= len(proxyV1Prefix) && b != proxyV1Prefix[n-1] {
			return ProxyHeader{}, ErrNoProxyHeader
		}
		if b == '\n' {
			break
		}
	}
	if n < 2 || buf[n-2] != '\r' {
		return ProxyHeader{}, errors.New("PROXY header not terminated by CRLF")
	}
	return ParseProxyV1(string(buf[:n-2]))
}

// ParseProxyV1 parses a v1 line without its trailing CRLF. Only TCP4 and TCP6
// are accepted: UNKNOWN carries no client address, which this service needs.
func ParseProxyV1(line string) (ProxyHeader, error) {
	f := strings.Split(line, " ")
	if len(f) != 6 || f[0] != "PROXY" {
		return ProxyHeader{}, fmt.Errorf("malformed PROXY header")
	}
	var want6 bool
	switch f[1] {
	case "TCP4":
	case "TCP6":
		want6 = true
	default:
		return ProxyHeader{}, fmt.Errorf("unsupported PROXY protocol family %q", f[1])
	}
	src, err := parseProxyAddr(f[2], f[4], want6)
	if err != nil {
		return ProxyHeader{}, fmt.Errorf("PROXY source: %w", err)
	}
	dst, err := parseProxyAddr(f[3], f[5], want6)
	if err != nil {
		return ProxyHeader{}, fmt.Errorf("PROXY destination: %w", err)
	}
	return ProxyHeader{Src: src, Dst: dst}, nil
}

func parseProxyAddr(ip, port string, want6 bool) (netip.AddrPort, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", ip)
	}
	if (want6 && !a.Is6()) || (!want6 && !a.Is4()) {
		return netip.AddrPort{}, fmt.Errorf("address %q does not match family", ip)
	}
	if port == "" || len(port) > 5 || (len(port) > 1 && port[0] == '0') {
		return netip.AddrPort{}, fmt.Errorf("bad port %q", port)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bad port %q", port)
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), nil
}
