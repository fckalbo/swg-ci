//go:build pam

package main

import (
	"fmt"

	"github.com/msteinert/pam/v2"
)

func pamAuthenticate(user, password string) (bool, error) {
	t, err := pam.StartFunc("", user, func(style int) (string, error) {
		switch style {
		case pam.PromptEchoOff:
			return password, nil
		case pam.PromptEchoOn:
			return user, nil
		default:
			return "", fmt.Errorf("unexpected PAM prompt style %d", style)
		}
	})
	if err != nil {
		return false, err
	}
	if err := t.Authenticate(0); err != nil {
		if err == pam.ErrAuth {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
