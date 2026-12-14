//go:build !linux

package ca

import "fmt"

func installLinux(caPath string, system bool) error {
	return fmt.Errorf("install-ca on linux requires building GOOS=linux")
}
