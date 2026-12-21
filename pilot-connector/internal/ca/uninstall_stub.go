//go:build !windows && !linux

package ca

import "errors"

// uninstallThumbprint: off Windows and Linux (macOS and the rest) the agent takes no CA out of a
// trust store. It returned nil as if it had (W7-LINUX R2).
func uninstallThumbprint(thumb string) error {
	_ = thumb
	return errors.New("removing a CA from the trust store is not supported on this system")
}
