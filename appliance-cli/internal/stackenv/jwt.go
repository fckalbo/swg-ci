package stackenv

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func execLookPath(name string) (string, error) {
	return exec.LookPath(name)
}

func generateJWTOpenSSL(priv, pub string) error {
	cmd := exec.Command("openssl", "genrsa", "-out", priv, "2048") //nolint:gosec // fixed args
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("openssl genrsa: %w: %s", err, out)
	}
	if err := os.Chmod(priv, 0o600); err != nil {
		return err
	}
	cmd = exec.Command("openssl", "rsa", "-in", priv, "-pubout", "-out", pub) //nolint:gosec
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("openssl rsa -pubout: %w: %s", err, out)
	}
	return os.Chmod(pub, 0o644)
}

// JWTPrivateExists reports whether keys exist under install root.
func JWTPrivateExists() bool {
	_, err := os.Stat(filepath.Join(JWTDir(), "private.pem"))
	return err == nil
}
