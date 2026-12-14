package stackenv

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// ProjectDotenvPath is the compose project .env (services use env_file: .env against install root).
func ProjectDotenvPath(installRoot string) string {
	return filepath.Join(installRoot, ".env")
}

func sameDotenvPath(a, b string) bool {
	if a == b {
		return true
	}
	sa, err1 := filepath.EvalSymlinks(a)
	sb, err2 := filepath.EvalSymlinks(b)
	if err1 == nil && err2 == nil && sa == sb {
		return true
	}
	return false
}

// stageProjectDotenvForCompose ensures installRoot/.env exists for compose env_file: .env resolution.
// When envFile is outside the tree (e.g. test AMASTAN_DOTENV_FORCE), content is copied for the call only.
func stageProjectDotenvForCompose(installRoot, envFile string) (cleanup func(), projectEnv string, err error) {
	projectEnv = ProjectDotenvPath(installRoot)
	noop := func() {}
	if sameDotenvPath(projectEnv, envFile) {
		if _, err := os.Stat(projectEnv); err != nil {
			return noop, projectEnv, fmt.Errorf("compose validate: project .env missing at %s", projectEnv)
		}
		return noop, projectEnv, nil
	}
	staged, err := os.ReadFile(envFile)
	if err != nil {
		return noop, projectEnv, fmt.Errorf("compose validate: read env file: %w", err)
	}
	var had bool
	var prev []byte
	if b, err := os.ReadFile(projectEnv); err == nil {
		had = true
		prev = b
	}
	if err := writeDotenvFile(projectEnv, staged); err != nil {
		return noop, projectEnv, err
	}
	return func() {
		if had {
			_ = writeDotenvFile(projectEnv, prev)
			return
		}
		_ = os.Remove(projectEnv)
	}, projectEnv, nil
}

func writeDotenvFile(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// DotenvPrevPath is the rollback file beside the installed project .env.
func DotenvPrevPath(installRoot string) string {
	return ProjectDotenvPath(installRoot) + ".prev"
}

// BackupDotenvBeforeInstall saves installRoot/.env to .env.prev (0600) when present.
func BackupDotenvBeforeInstall(installRoot string) error {
	dest := ProjectDotenvPath(installRoot)
	prev := DotenvPrevPath(installRoot)
	if _, err := os.Stat(dest); err != nil {
		if os.IsNotExist(err) {
			_ = os.Remove(prev)
			return nil
		}
		return err
	}
	return copyDotenvFile(dest, prev)
}

// RestoreDotenvFromPrev rolls back after a failed compose validate post-install.
func RestoreDotenvFromPrev(installRoot string) error {
	dest := ProjectDotenvPath(installRoot)
	prev := DotenvPrevPath(installRoot)
	if _, err := os.Stat(prev); err != nil {
		if os.IsNotExist(err) {
			_ = os.Remove(dest)
			return nil
		}
		return err
	}
	if err := copyDotenvFile(prev, dest); err != nil {
		return err
	}
	return os.Remove(prev)
}

func copyDotenvFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Chmod(0o600)
}
