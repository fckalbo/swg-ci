//go:build !windows && !linux

package rbiopen

import "errors"

// OpenHTTPS opens nothing off Windows and Linux (macOS and the rest). It returned nil, so the
// reconciler logged "opened" and never retried; now it fails and says why (W7-LINUX R2).
func OpenHTTPS(url string) error {
	_ = url
	return errors.New("rbiopen: this agent cannot open a browser in the user's session on this system")
}
