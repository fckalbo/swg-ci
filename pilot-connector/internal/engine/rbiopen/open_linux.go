//go:build linux

package rbiopen

import (
	"errors"
	"net/url"
	"strings"
)

// Opener hands the URL to the signed-in user's session helper, which runs xdg-open in that
// user's session and says whether it worked (W7-LINUX L4). The Linux service sets it; root never
// opens a browser. Unset (no service, a test), nothing is opened and OpenHTTPS says so: it
// returned nil before P1a, so the reconciler logged "opened" and never retried (gap P10).
var Opener func(url string) error

// OpenHTTPS opens a safe-browsing (RBI) launch URL in the signed-in user's session. The URL is
// checked as the session helper checks it (checkOpenURL, round 3): http(s) with a host, no
// userinfo, no spaces or control characters.
func OpenHTTPS(raw string) error {
	u := strings.TrimSpace(raw)
	if u == "" || len(u) > 4096 || strings.ContainsFunc(u, func(r rune) bool { return r <= 0x20 || r == 0x7f }) {
		return errors.New("rbiopen: refusing a URL with spaces or control characters")
	}
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.User != nil {
		return errors.New("rbiopen: refusing non-http url")
	}
	if Opener == nil {
		return errors.New("rbiopen: the Linux agent cannot open a browser in the user's session without its service and session helper")
	}
	return Opener(u)
}
