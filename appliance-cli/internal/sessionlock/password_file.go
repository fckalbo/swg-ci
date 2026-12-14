package sessionlock

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
)

// HashPassword returns an argon2id PHC record for the console password. Unlike
// HashRecoveryCode it keeps the password byte-for-byte (no trimming).
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("empty password")
	}
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argon2Memory, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// verifyArgon2idExact checks secret against stored without trimming it.
func verifyArgon2idExact(stored, secret string) (bool, error) {
	if secret == "" {
		return false, nil
	}
	parts := strings.Split(strings.TrimSpace(stored), "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("malformed password hash")
	}
	var mem, timeCost, threads uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false, fmt.Errorf("parse argon2 params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}
	got := argon2.IDKey([]byte(secret), salt, timeCost, mem, uint8(threads), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// ValidPasswordHash reports whether s looks like a record HashPassword produced.
func ValidPasswordHash(s string) bool {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var mem, timeCost, threads uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false
	}
	if _, err := base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return false
	}
	if _, err := base64.RawStdEncoding.DecodeString(parts[5]); err != nil {
		return false
	}
	return !strings.ContainsAny(s, " \t\r\n")
}

// FilePasswordVerifier checks the console password against the argon2id hash
// Setup stores (amastan-priv console-password-install). Missing file means
// "not configured" so a chained verifier can try the next method.
type FilePasswordVerifier struct {
	Path string
}

func (f FilePasswordVerifier) VerifyPassword(username, password string) (bool, error) {
	if username != ConsoleUser {
		return false, nil
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, ErrAuthenticatorUnavailable
		}
		return false, err
	}
	line := strings.TrimSpace(string(data))
	if line == "" {
		return false, ErrAuthenticatorUnavailable
	}
	return verifyArgon2idExact(line, password)
}

// ChainVerifier tries each authenticator in order; one that is unavailable
// (ErrAuthenticatorUnavailable) passes to the next. The first real answer wins.
type ChainVerifier []PasswordAuthenticator

func (c ChainVerifier) VerifyPassword(username, password string) (bool, error) {
	for _, a := range c {
		if a == nil {
			continue
		}
		ok, err := a.VerifyPassword(username, password)
		if errors.Is(err, ErrAuthenticatorUnavailable) {
			continue
		}
		return ok, err
	}
	return false, ErrAuthenticatorUnavailable
}

// InstallPasswordHash moves a staged hash into place (mode 0600) after checking
// its format, then removes the staging file.
func InstallPasswordHash(staging, dest string) error {
	data, err := os.ReadFile(staging)
	if err != nil {
		return err
	}
	line := strings.TrimSpace(string(data))
	if !ValidPasswordHash(line) {
		_ = os.Remove(staging)
		return errors.New("console password hash: staging file is not an argon2id record")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, []byte(line+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	_ = os.Remove(staging)
	return nil
}
