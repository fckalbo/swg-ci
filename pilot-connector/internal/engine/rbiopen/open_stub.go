//go:build !windows

package rbiopen

// OpenHTTPS opens url in the default browser (no-op on non-Windows builds).
func OpenHTTPS(url string) error {
	_ = url
	return nil
}
