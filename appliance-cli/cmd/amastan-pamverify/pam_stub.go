//go:build !pam

package main

import "errors"

func pamAuthenticate(user, password string) (bool, error) {
	_ = user
	_ = password
	return false, errors.New("built without pam tag (use CGO_ENABLED=1 go build -tags pam)")
}
