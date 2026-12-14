package setup

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// validateOperatorSecret enforces exact bytes (no trim): no whitespace, min length.
func validateOperatorSecret(value, fieldName string, minLen int) error {
	if value == "" {
		return fmt.Errorf("%s is required", fieldName)
	}
	if strings.TrimSpace(value) != value || strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("%s must not contain spaces (type exactly as at boot)", fieldName)
	}
	if len(value) < minLen {
		return fmt.Errorf("%s must be at least %d characters", fieldName, minLen)
	}
	return nil
}

func truncateLastRune(s string) string {
	if s == "" {
		return s
	}
	_, size := utf8.DecodeLastRuneInString(s)
	return s[:len(s)-size]
}
