//go:build !windows

package ca

import "fmt"

func installWindows(caPath string, system bool) error {
	return fmt.Errorf("install-ca on windows requires building GOOS=windows")
}
