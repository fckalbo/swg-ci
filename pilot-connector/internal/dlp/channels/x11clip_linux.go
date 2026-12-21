//go:build linux

package channels

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A minimal X11 client (no cgo, no new module): connect to the session's local display, follow
// the CLIPBOARD owner with XFixes, and read the UTF8_STRING it offers. It only reads: it never
// takes or clears a selection (no SetSelectionOwner), and it never sends the text anywhere.
// Local displays only (":N", "unix:N"); an X display over TCP is refused.

const (
	x11OpCreateWindow     = 1
	x11OpDeleteProperty   = 19
	x11OpGetProperty      = 20
	x11OpConvertSelection = 24
	x11OpInternAtom       = 16
	x11OpQueryExtension   = 98

	x11EventSelectionNotify = 31

	xfixesQueryVersion          = 0
	xfixesSelectSelectionInput  = 2
	xfixesSetSelectionOwnerMask = 1

	x11ReplyTimeout = 3 * time.Second
)

var (
	x11SocketDir = "/tmp/.X11-unix"
	// dialX11 connects to display number n: the abstract socket first, then the file socket.
	dialX11 = func(n int) (net.Conn, error) {
		c, err := net.DialTimeout("unix", "@"+filepath.Join(x11SocketDir, "X"+strconv.Itoa(n)), x11ReplyTimeout)
		if err == nil {
			return c, nil
		}
		return net.DialTimeout("unix", filepath.Join(x11SocketDir, "X"+strconv.Itoa(n)), x11ReplyTimeout)
	}
	x11Hostname = os.Hostname
)

var errX11Timeout = errors.New("x11: no reply in time")

// localDisplayNumber parses ":N", ":N.S", "unix:N" and "unix:N.S".
func localDisplayNumber(d string) (int, bool) {
	host, rest, ok := strings.Cut(d, ":")
	if !ok || (host != "" && host != "unix") || strings.HasPrefix(rest, ":") {
		return 0, false
	}
	num, _, _ := strings.Cut(rest, ".")
	n, err := strconv.Atoi(num)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// xauthCookie finds the MIT-MAGIC-COOKIE-1 for display n in an Xauthority file: an entry for
// this host (family Local) or any host (family Wild), for this display or for every display.
func xauthCookie(path string, n int, hostname string) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	const familyLocal, familyWild = 256, 65535
	want := strconv.Itoa(n)
	var fallback []byte
	for len(raw) >= 2 {
		family := binary.BigEndian.Uint16(raw)
		raw = raw[2:]
		var fields [4][]byte
		for i := range fields {
			if len(raw) < 2 {
				return fallback
			}
			l := int(binary.BigEndian.Uint16(raw))
			if len(raw) < 2+l {
				return fallback
			}
			fields[i], raw = raw[2:2+l], raw[2+l:]
		}
		addr, number, name, data := string(fields[0]), string(fields[1]), string(fields[2]), fields[3]
		if name != "MIT-MAGIC-COOKIE-1" || (number != want && number != "") {
			continue
		}
		switch {
		case family == familyLocal && addr == hostname:
			return data
		case family == familyWild && fallback == nil:
			fallback = data
		}
	}
	return fallback
}

type x11Clipboard struct {
	conn        net.Conn
	win         uint32
	clipboard   uint32
	utf8        uint32
	prop        uint32
	incr        uint32
	xfixesMajor byte
	xfixesEvent byte
	pending     [][]byte // XFixes events read while waiting for a reply
}

func pad4(n int) int { return (4 - n%4) % 4 }

func openX11Clipboard(getenv func(string) string) (ClipboardSource, error) {
	n, ok := localDisplayNumber(getenv("DISPLAY"))
	if !ok {
		return nil, &clipboardStatusError{"unsupported_remote_display", fmt.Errorf("DISPLAY %q is not a local display", getenv("DISPLAY"))}
	}
	conn, err := dialX11(n)
	if err != nil {
		return nil, &clipboardStatusError{"error_x11_connect", err}
	}
	auth := getenv("XAUTHORITY")
	if auth == "" {
		if home := getenv("HOME"); home != "" {
			auth = filepath.Join(home, ".Xauthority")
		}
	}
	host, _ := x11Hostname()
	var cookie []byte
	if auth != "" {
		cookie = xauthCookie(auth, n, host)
	}
	c := &x11Clipboard{conn: conn}
	if err := c.setup(cookie); err != nil {
		conn.Close()
		var se *clipboardStatusError
		if errors.As(err, &se) {
			return nil, err
		}
		return nil, &clipboardStatusError{"error_x11_setup", err}
	}
	return c, nil
}

func (c *x11Clipboard) setup(cookie []byte) error {
	name := ""
	if len(cookie) > 0 {
		name = "MIT-MAGIC-COOKIE-1"
	}
	req := make([]byte, 12, 12+len(name)+pad4(len(name))+len(cookie)+pad4(len(cookie)))
	req[0] = 'l' // little-endian
	binary.LittleEndian.PutUint16(req[2:], 11)
	binary.LittleEndian.PutUint16(req[6:], uint16(len(name)))
	binary.LittleEndian.PutUint16(req[8:], uint16(len(cookie)))
	req = append(req, name...)
	req = append(req, make([]byte, pad4(len(name)))...)
	req = append(req, cookie...)
	req = append(req, make([]byte, pad4(len(cookie)))...)
	_ = c.conn.SetDeadline(time.Now().Add(x11ReplyTimeout))
	defer c.conn.SetDeadline(time.Time{})
	if _, err := c.conn.Write(req); err != nil {
		return err
	}
	head := make([]byte, 8)
	if _, err := io.ReadFull(c.conn, head); err != nil {
		return err
	}
	more := make([]byte, int(binary.LittleEndian.Uint16(head[6:]))*4)
	if _, err := io.ReadFull(c.conn, more); err != nil {
		return err
	}
	if head[0] != 1 {
		reason := ""
		if head[0] == 0 && int(head[1]) <= len(more) {
			reason = string(more[:head[1]])
		}
		return fmt.Errorf("x11 connection refused (%d): %s", head[0], strings.TrimSpace(reason))
	}
	if len(more) < 32 {
		return errors.New("x11 setup reply too short")
	}
	idBase := binary.LittleEndian.Uint32(more[4:])
	idMask := binary.LittleEndian.Uint32(more[8:])
	vendorLen := int(binary.LittleEndian.Uint16(more[16:]))
	nFormats := int(more[21])
	rootAt := 32 + vendorLen + pad4(vendorLen) + 8*nFormats
	if idMask == 0 || len(more) < rootAt+4 || more[20] == 0 {
		return errors.New("x11 setup reply has no screen")
	}
	root := binary.LittleEndian.Uint32(more[rootAt:])
	c.win = idBase | (1 << bits.TrailingZeros32(idMask))

	for _, a := range []struct {
		name string
		dst  *uint32
	}{{"CLIPBOARD", &c.clipboard}, {"UTF8_STRING", &c.utf8}, {"AMASTAN_DLP_CLIP", &c.prop}, {"INCR", &c.incr}} {
		r, err := c.roundTrip(x11OpInternAtom, 0, withName(nil, a.name))
		if err != nil {
			return err
		}
		*a.dst = binary.LittleEndian.Uint32(r[8:])
	}
	// An input-only 1x1 window to receive the selection; never mapped.
	body := le32(nil, c.win, root)
	body = append(body, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 2, 0) // x, y, width 1, height 1, border 0, InputOnly
	body = le32(body, 0, 0)                                 // visual CopyFromParent, no values
	if err := c.send(x11OpCreateWindow, 0, body); err != nil {
		return err
	}
	r, err := c.roundTrip(x11OpQueryExtension, 0, withName(nil, "XFIXES"))
	if err != nil {
		return err
	}
	if r[8] == 0 {
		return &clipboardStatusError{"unsupported_no_xfixes", errors.New("the X server has no XFIXES extension")}
	}
	c.xfixesMajor, c.xfixesEvent = r[9], r[10]
	if _, err := c.roundTrip(c.xfixesMajor, xfixesQueryVersion, le32(nil, 5, 0)); err != nil {
		return err
	}
	return c.send(c.xfixesMajor, xfixesSelectSelectionInput, le32(nil, c.win, c.clipboard, xfixesSetSelectionOwnerMask))
}

func le32(b []byte, vs ...uint32) []byte {
	for _, v := range vs {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return b
}

func withName(b []byte, name string) []byte {
	b = binary.LittleEndian.AppendUint16(b, uint16(len(name)))
	b = append(b, 0, 0)
	b = append(b, name...)
	return append(b, make([]byte, pad4(len(name)))...)
}

func (c *x11Clipboard) send(op, data byte, body []byte) error {
	req := make([]byte, 4, 4+len(body))
	req[0], req[1] = op, data
	binary.LittleEndian.PutUint16(req[2:], uint16((4+len(body))/4))
	req = append(req, body...)
	_ = c.conn.SetWriteDeadline(time.Now().Add(x11ReplyTimeout))
	_, err := c.conn.Write(req)
	return err
}

// readPacket reads one reply, event or error. With a deadline, a timeout before the first byte
// leaves the stream in step and gives errX11Timeout; any other failure breaks the connection.
func (c *x11Clipboard) readPacket(deadline time.Time) ([]byte, error) {
	_ = c.conn.SetReadDeadline(deadline)
	p := make([]byte, 32)
	n, err := io.ReadFull(c.conn, p)
	if err != nil {
		var ne net.Error
		if n == 0 && errors.As(err, &ne) && ne.Timeout() {
			return nil, errX11Timeout
		}
		return nil, err
	}
	if p[0] == 1 { // a reply: more data follows
		_ = c.conn.SetReadDeadline(time.Now().Add(x11ReplyTimeout))
		extra := int(binary.LittleEndian.Uint32(p[4:])) * 4
		if extra > 0 {
			if extra > 16<<20 {
				return nil, errors.New("x11 reply too large")
			}
			more := make([]byte, extra)
			if _, err := io.ReadFull(c.conn, more); err != nil {
				return nil, err
			}
			p = append(p, more...)
		}
	}
	return p, nil
}

func (c *x11Clipboard) isOwnerEvent(p []byte) bool {
	return p[0]&0x7f == c.xfixesEvent && binary.LittleEndian.Uint32(p[12:]) == c.clipboard
}

// roundTrip sends a request and waits for its reply; owner events read meanwhile are queued.
func (c *x11Clipboard) roundTrip(op, data byte, body []byte) ([]byte, error) {
	if err := c.send(op, data, body); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(x11ReplyTimeout)
	for {
		p, err := c.readPacket(deadline)
		if err != nil {
			return nil, err
		}
		switch {
		case p[0] == 1:
			return p, nil
		case p[0] == 0:
			return nil, fmt.Errorf("x11 error %d for request %d", p[1], op)
		case c.xfixesEvent != 0 && c.isOwnerEvent(p):
			c.pending = append(c.pending, p)
		}
	}
}

func (c *x11Clipboard) Next(ctx context.Context, max int) (string, int64, bool, error) {
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetReadDeadline(time.Now()) })
	defer stop()
	for {
		var p []byte
		if len(c.pending) > 0 {
			p, c.pending = c.pending[0], c.pending[1:]
		} else {
			var err error
			p, err = c.readPacket(time.Time{})
			if err != nil {
				if ctx.Err() != nil {
					return "", 0, false, ctx.Err()
				}
				return "", 0, false, err
			}
		}
		if p[0] == 0 || p[0] == 1 || !c.isOwnerEvent(p) {
			continue
		}
		if owner := binary.LittleEndian.Uint32(p[8:]); owner == 0 || owner == c.win {
			continue // the clipboard was emptied (its owner left)
		}
		return c.read(ctx, max)
	}
}

// read asks the owner for UTF8_STRING into our window's property, then reads and deletes it.
func (c *x11Clipboard) read(ctx context.Context, max int) (string, int64, bool, error) {
	if err := c.send(x11OpConvertSelection, 0, le32(nil, c.win, c.clipboard, c.utf8, c.prop, 0)); err != nil {
		return "", 0, false, err
	}
	deadline := time.Now().Add(x11ReplyTimeout)
	for {
		p, err := c.readPacket(deadline)
		if errors.Is(err, errX11Timeout) && ctx.Err() == nil {
			return "", 0, false, nil // the owner did not answer: skip this copy
		}
		if err != nil {
			return "", 0, false, err
		}
		if p[0] == 0 || p[0] == 1 {
			continue
		}
		if c.isOwnerEvent(p) {
			c.pending = append(c.pending, p)
			continue
		}
		if p[0]&0x7f != x11EventSelectionNotify || binary.LittleEndian.Uint32(p[8:]) != c.win {
			continue
		}
		if binary.LittleEndian.Uint32(p[20:]) == 0 {
			return "", 0, false, nil // no text (an image, a file list)
		}
		break
	}
	words := uint32((max + 3) / 4)
	r, err := c.roundTrip(x11OpGetProperty, 1, le32(nil, c.win, c.prop, 0, 0, words))
	if err != nil {
		return "", 0, false, err
	}
	format, typ := r[1], binary.LittleEndian.Uint32(r[8:])
	after := binary.LittleEndian.Uint32(r[12:])
	vlen := int(binary.LittleEndian.Uint32(r[16:]))
	if after > 0 {
		_ = c.send(x11OpDeleteProperty, 0, le32(nil, c.win, c.prop))
	}
	if typ == c.incr && format == 32 && vlen >= 1 && len(r) >= 36 {
		// A large copy (INCR transfer): its size is known, its text is not fetched or scanned.
		return "", int64(binary.LittleEndian.Uint32(r[32:])), true, nil
	}
	if format != 8 || len(r) < 32+vlen {
		return "", 0, false, nil
	}
	text := string(r[32 : 32+vlen])
	return text, int64(vlen) + int64(after), true, nil
}

func (c *x11Clipboard) Close() error { return c.conn.Close() }
