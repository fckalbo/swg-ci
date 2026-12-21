//go:build !windows && !linux

package rbiopen

import "testing"

// W7-LINUX R2: off Windows and Linux (macOS and the rest) the agent opens no browser. OpenHTTPS
// returned nil, so the reconciler logged "opened" and never retried. Runs here under GOOS=js
// (node); on macOS it is the same file.
func TestOtherOSOpenHTTPSSaysItCannot(t *testing.T) {
	if err := OpenHTTPS("https://kasm.example.test/session"); err == nil {
		t.Fatal("nothing was opened: OpenHTTPS must return an error")
	}
}
