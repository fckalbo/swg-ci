//go:build !windows

package ca

func uninstallThumbprint(thumb string) error {
	_ = thumb
	return nil
}
