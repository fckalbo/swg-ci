package setup

import (
	"fmt"
	"os"
	"strings"
)

const passwordFileMode = 0o600

// LoadPasswordFile reads a mode-0600 file and returns the secret (caller must wipe).
func LoadPasswordFile(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("password file path is empty")
	}
	st, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("password file: %w", err)
	}
	if st.Mode().Perm()&0o177 != 0 {
		return "", fmt.Errorf("password file %q must be mode 0600 or tighter", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	pw := strings.TrimRight(string(data), "\n\r")
	if pw == "" {
		return "", fmt.Errorf("password file is empty")
	}
	return pw, nil
}

func wipeString(s *string) {
	if s == nil {
		return
	}
	b := []byte(*s)
	for i := range b {
		b[i] = 0
	}
	*s = ""
}
