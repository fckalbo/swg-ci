package setup

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"unicode"
)

//go:embed password_policy.json
var passwordPolicyJSON []byte

//go:embed common_passwords.txt
var commonPasswordsTxt []byte

type passwordPolicySpec struct {
	MinLength               int  `json:"min_length"`
	MaxBytes                int  `json:"max_bytes"`
	RefuseCommon            bool `json:"refuse_common"`
	RefuseUsernameSubstring bool `json:"refuse_username_substring"`
}

var (
	policyOnce sync.Once
	policySpec passwordPolicySpec
	policyErr  error
	commonOnce sync.Once
	commonSet  map[string]struct{}
	commonErr  error
)

func loadPasswordPolicy() (passwordPolicySpec, error) {
	policyOnce.Do(func() {
		policySpec = passwordPolicySpec{MinLength: 12, MaxBytes: 72, RefuseCommon: true, RefuseUsernameSubstring: true}
		if err := json.Unmarshal(passwordPolicyJSON, &policySpec); err != nil {
			policyErr = fmt.Errorf("password policy JSON: %w", err)
			return
		}
		if policySpec.MinLength < 1 {
			policySpec.MinLength = 12
		}
		if policySpec.MaxBytes < 1 {
			policySpec.MaxBytes = 72
		}
	})
	return policySpec, policyErr
}

func loadCommonPasswords() (map[string]struct{}, error) {
	commonOnce.Do(func() {
		out := make(map[string]struct{})
		sc := bufio.NewScanner(bytes.NewReader(commonPasswordsTxt))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out[strings.ToLower(line)] = struct{}{}
		}
		if err := sc.Err(); err != nil {
			commonErr = err
			return
		}
		if len(out) == 0 {
			commonErr = fmt.Errorf("common-password list is empty")
			return
		}
		commonSet = out
	})
	return commonSet, commonErr
}

// ValidateConsolePassword applies the shared console password rule (F-192 / W2-F):
// length from password_policy.json, common list, no username substring.
func ValidateConsolePassword(password, username string) error {
	spec, err := loadPasswordPolicy()
	if err != nil {
		return err
	}
	pw := strings.TrimSpace(password) // NFKC not required for ASCII-centric Setup passwords
	if pw == "" {
		return fmt.Errorf("password is required")
	}
	if len([]rune(pw)) < spec.MinLength {
		return fmt.Errorf("password must be at least %d characters", spec.MinLength)
	}
	if len(pw) > spec.MaxBytes {
		return fmt.Errorf("password must be at most %d bytes", spec.MaxBytes)
	}
	if spec.RefuseCommon {
		common, err := loadCommonPasswords()
		if err != nil {
			return fmt.Errorf("common-password list unavailable: %w", err)
		}
		if _, hit := common[strings.ToLower(pw)]; hit {
			return fmt.Errorf("password is too common; choose a different one")
		}
	}
	if spec.RefuseUsernameSubstring {
		uname := strings.ToLower(strings.TrimSpace(username))
		if len(uname) >= 3 && strings.Contains(strings.ToLower(pw), uname) {
			return fmt.Errorf("password must not contain the username")
		}
	}
	// Keep a basic class check so an all-letter 12-char word that is not on the list
	// still needs some variety (matches prior PasswordStrength intent without lowering the floor).
	if passwordClassCount(pw) < 2 {
		return fmt.Errorf("password is too weak")
	}
	return nil
}

func passwordClassCount(pw string) int {
	var lower, upper, digit, other bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	n := 0
	for _, ok := range []bool{lower, upper, digit, other} {
		if ok {
			n++
		}
	}
	return n
}
