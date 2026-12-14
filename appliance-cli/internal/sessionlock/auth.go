package sessionlock

import "errors"

// PasswordAuthenticator checks the console/SSH user password (PAM in production).
type PasswordAuthenticator interface {
	VerifyPassword(username, password string) (ok bool, err error)
}

// ErrAuthenticatorUnavailable means no PAM helper is installed (not a bad password).
var ErrAuthenticatorUnavailable = errors.New("password authentication is not available")
