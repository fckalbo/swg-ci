package diskencrypt

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Recovery alphabet excludes ambiguous glyphs (no 0/O/1/I/l).
const recoveryAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz"

const (
	recoveryGroups   = 6
	recoveryGroupLen = 4
)

// Entropy: log2(|alphabet|^totalChars) with |alphabet|=len(recoveryAlphabet), totalChars=24.
const recoveryEntropyBitsComment = "uniform alphabet, 24 chars"

func randomRecoveryChar() (byte, error) {
	n := len(recoveryAlphabet)
	// Rejection sampling — no modulo bias.
	limit := (256 / n) * n
	for {
		var buf [1]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, err
		}
		if int(buf[0]) < limit {
			return recoveryAlphabet[int(buf[0])%n], nil
		}
	}
}

// GenerateRecoveryCode returns a human-readable code (6 groups of 4, dashed).
func GenerateRecoveryCode() (string, error) {
	var b strings.Builder
	for g := 0; g < recoveryGroups; g++ {
		if g > 0 {
			b.WriteByte('-')
		}
		for i := 0; i < recoveryGroupLen; i++ {
			ch, err := randomRecoveryChar()
			if err != nil {
				return "", err
			}
			b.WriteByte(ch)
		}
	}
	return b.String(), nil
}

// ValidateRecoveryShape checks format without verifying the hash.
func ValidateRecoveryShape(code string) error {
	code = strings.TrimSpace(code)
	parts := strings.Split(code, "-")
	if len(parts) != recoveryGroups {
		return errors.New("recovery code must have 6 groups")
	}
	for _, p := range parts {
		if len(p) != recoveryGroupLen {
			return fmt.Errorf("group %q must be %d characters", p, recoveryGroupLen)
		}
		for _, r := range p {
			if !strings.ContainsRune(recoveryAlphabet, r) {
				return fmt.Errorf("invalid character %q in recovery code", string(r))
			}
		}
	}
	return nil
}

// LastGroup returns the final group (used for setup wizard confirmation).
func LastGroup(code string) (string, error) {
	if err := ValidateRecoveryShape(code); err != nil {
		return "", err
	}
	parts := strings.Split(strings.TrimSpace(code), "-")
	return parts[len(parts)-1], nil
}

// RecoveryEntropyBits estimates Shannon entropy of a uniformly random code from our alphabet.
func RecoveryEntropyBits() float64 {
	return float64(recoveryGroups*recoveryGroupLen) * math.Log2(float64(len(recoveryAlphabet)))
}
