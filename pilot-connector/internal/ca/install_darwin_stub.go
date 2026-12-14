//go:build !darwin

package ca

import "fmt"

func installDarwin(caPath string, system bool) error {
	return fmt.Errorf("install-ca on darwin requires building GOOS=darwin")
}
