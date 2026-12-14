package pamauth

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
)

// HelperVerifier delegates password checks to a CGO-enabled helper binary (static main CLI stays CGO-free).
type HelperVerifier struct {
	Path string
}

// DefaultHelperPath resolves the PAM helper installed beside the CLI.
func DefaultHelperPath() string {
	return diskencrypt.ResolvePAMHelperPath()
}

// NewHelperVerifier returns a verifier that execs the helper at path (empty path → unavailable errors).
func NewHelperVerifier(path string) HelperVerifier {
	return HelperVerifier{Path: path}
}

// VerifyPassword runs the helper with username and password on stdin.
func (h HelperVerifier) VerifyPassword(username, password string) (bool, error) {
	path := strings.TrimSpace(h.Path)
	if path == "" {
		return false, sessionlock.ErrAuthenticatorUnavailable
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return false, sessionlock.ErrAuthenticatorUnavailable
		}
		return false, err
	}
	cmd := exec.Command(path, "--user", username)
	cmd.Stdin = bytes.NewBufferString(password + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		switch exitErr.ExitCode() {
		case 1:
			return false, nil
		case 2:
			return false, fmt.Errorf("pam helper: %s", strings.TrimSpace(stderr.String()))
		}
	}
	return false, err
}
