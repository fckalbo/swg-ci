package tlsbump

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
)

// countingReader counts how many bytes the parser consumed.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestReadProxyV1Valid(t *testing.T) {
	cases := []struct {
		in       string
		src, dst string
	}{
		{"PROXY TCP4 203.0.113.7 192.0.2.1 51000 8444\r\n", "203.0.113.7:51000", "192.0.2.1:8444"},
		{"PROXY TCP6 2001:db8::1 2001:db8::2 1 65535\r\n", "[2001:db8::1]:1", "[2001:db8::2]:65535"},
		{"PROXY TCP6 ::ffff:198.51.100.4 ::1 0 443\r\n", "198.51.100.4:0", "[::1]:443"},
	}
	for _, tc := range cases {
		const tail = "\x16\x03\x01TLS"
		r := strings.NewReader(tc.in + tail)
		h, err := ReadProxyV1(r)
		if err != nil {
			t.Fatalf("%q: %v", tc.in, err)
		}
		if h.Src != netip.MustParseAddrPort(tc.src) || h.Dst != netip.MustParseAddrPort(tc.dst) {
			t.Fatalf("%q: got src=%s dst=%s", tc.in, h.Src, h.Dst)
		}
		rest, _ := io.ReadAll(r)
		if string(rest) != tail {
			t.Fatalf("%q: header reader consumed past CRLF; rest=%q", tc.in, rest)
		}
	}
}

func TestReadProxyV1Missing(t *testing.T) {
	for _, in := range []string{"", "\x16\x03\x01\x02\x00\x01\x00", "GET / HTTP/1.1\r\n", "proxy TCP4 1.2.3.4 1.2.3.4 1 1\r\n"} {
		cr := &countingReader{r: strings.NewReader(in)}
		_, err := ReadProxyV1(cr)
		if !errors.Is(err, ErrNoProxyHeader) {
			t.Fatalf("%q: want ErrNoProxyHeader, got %v", in, err)
		}
		if cr.n > 1 {
			t.Fatalf("%q: read %d bytes before rejecting; want fail-fast on first byte", in, cr.n)
		}
	}
}

func TestReadProxyV1Garbage(t *testing.T) {
	bad := []string{
		"PROXY UNKNOWN\r\n",
		"PROXY UNKNOWN 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY TCP5 1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY TCP4 notanip 5.6.7.8 1 2\r\n",
		"PROXY TCP4 2001:db8::1 5.6.7.8 1 2\r\n",
		"PROXY TCP6 1.2.3.4 2001:db8::1 1 2\r\n",
		"PROXY TCP6 fe80::1%eth0 2001:db8::1 1 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 70000 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 -1 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 01 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 3\r\n",
		"PROXY TCP4  1.2.3.4 5.6.7.8 1 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 1 2",
		"PROXY \r\n",
	}
	for _, in := range bad {
		if h, err := ReadProxyV1(strings.NewReader(in)); err == nil {
			t.Fatalf("%q: accepted as %+v", in, h)
		}
	}
}

func TestReadProxyV1Overlong(t *testing.T) {
	in := "PROXY TCP4 " + strings.Repeat("1", 200) + "\r\n"
	cr := &countingReader{r: strings.NewReader(in)}
	_, err := ReadProxyV1(cr)
	if err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Fatalf("want overlong error, got %v", err)
	}
	if cr.n > MaxProxyV1Len {
		t.Fatalf("read %d bytes, limit is %d", cr.n, MaxProxyV1Len)
	}
	// 107 bytes without LF is still rejected.
	in = "PROXY " + strings.Repeat("x", MaxProxyV1Len-6)
	if _, err := ReadProxyV1(bytes.NewReader([]byte(in))); err == nil {
		t.Fatal("107-byte line without LF accepted")
	}
}
