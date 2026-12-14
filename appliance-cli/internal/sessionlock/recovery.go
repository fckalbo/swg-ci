package sessionlock

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/argon2"
)

// RecoveryVerifier checks a one-time recovery code against a stored slow hash.
type RecoveryVerifier interface {
	VerifyRecovery(code string) (ok bool, err error)
}

// ErrRecoveryUnavailable means no recovery hash is configured on this appliance.
var ErrRecoveryUnavailable = errors.New("recovery unlock is not configured")

const (
	argon2Time    = 1
	argon2Memory  = 64 * 1024
	argon2Threads = 4
	argon2KeyLen  = 32
	argon2SaltLen = 16
)

// HashRecoveryCode returns a PHC-style argon2id record suitable for on-disk storage.
func HashRecoveryCode(code string) (string, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return "", errors.New("empty recovery code")
	}
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(code), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argon2Memory, argon2Time, argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

func verifyArgon2id(stored, code string) (bool, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return false, nil
	}
	stored = strings.TrimSpace(stored)
	if !strings.HasPrefix(stored, "$argon2id$") {
		return false, errors.New("unsupported recovery hash format")
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 6 {
		return false, errors.New("malformed recovery hash")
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
	got := argon2.IDKey([]byte(code), salt, timeCost, mem, uint8(threads), uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, nil
	}
	return true, nil
}

// FileRecoveryVerifier reads a single-line argon2id hash from path.
type FileRecoveryVerifier struct {
	Path string
}

func (f FileRecoveryVerifier) VerifyRecovery(code string) (bool, error) {
	if strings.TrimSpace(f.Path) == "" {
		return false, ErrRecoveryUnavailable
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, ErrRecoveryUnavailable
		}
		return false, err
	}
	line := strings.TrimSpace(string(data))
	if line == "" {
		return false, ErrRecoveryUnavailable
	}
	return verifyArgon2id(line, code)
}

// StaticRecoveryVerifier is used in unit tests.
type StaticRecoveryVerifier struct {
	Hash string
	Err  error
}

func (s StaticRecoveryVerifier) VerifyRecovery(code string) (bool, error) {
	if s.Err != nil {
		return false, s.Err
	}
	return verifyArgon2id(s.Hash, code)
}
