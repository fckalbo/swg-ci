package stackenv

import (
	"fmt"
	"strings"
)

// FormatDotenvValue returns a Docker Compose–safe .env value (single-quoted).
func FormatDotenvValue(v string) (string, error) {
	if strings.ContainsAny(v, "\r\n") {
		return "", fmt.Errorf("dotenv: value for key contains newline")
	}
	if strings.ContainsRune(v, '\'') {
		return "", fmt.Errorf("dotenv: value contains single quote (refuse rather than mis-encode)")
	}
	return "'" + v + "'", nil
}

// UnquoteDotenvValue strips one matching pair of surrounding '…' or "…" (Compose / bash style).
func UnquoteDotenvValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		switch s[0] {
		case '\'':
			if s[len(s)-1] == '\'' {
				return s[1 : len(s)-1]
			}
		case '"':
			if s[len(s)-1] == '"' {
				return s[1 : len(s)-1]
			}
		}
	}
	return s
}
