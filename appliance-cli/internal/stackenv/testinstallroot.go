package stackenv

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// LinkInstallRootForTest returns a disposable install root: symlinks to repo children except
// .env, secrets and config. secrets/ is a real, empty directory of the temporary root (a link
// would send writes into the checkout). config/ is a copy of the checkout's config/ so tests
// that call EnsureJWTKeypair cannot write config/jwt/*.pem into the real tree (F-135).
func LinkInstallRootForTest(t *testing.T, repo string) string {
	t.Helper()
	root := t.TempDir()
	entries, err := os.ReadDir(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == ".env" || name == ".env.prev" || name == ServiceSecretsDirName {
			continue
		}
		target := filepath.Join(repo, name)
		link := filepath.Join(root, name)
		if name == "config" {
			if err := copyDirForTest(target, link); err != nil {
				t.Fatalf("copy config/ into test install root: %v", err)
			}
			continue
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(ServiceSecretsDir(root), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(root, ".env"))
		_ = os.Remove(filepath.Join(root, ".env.prev"))
	})
	return root
}

// copyDirForTest recursively copies src to dst (files and directories only; symlinks are
// followed as files). Used so the test install root owns its config/ tree.
func copyDirForTest(src, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		out := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(out, info.Mode().Perm())
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(target, out)
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(f, in)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
}

// EnableDisposableVMForTest gates Goblin --fixture and other test-only setup paths.
func EnableDisposableVMForTest(t *testing.T) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
}

// InstallFakeReleaseEnvForTest points MergeReleaseEnv at a temp release.env (product tag + Goblin pins).
func InstallFakeReleaseEnvForTest(t *testing.T) {
	t.Helper()
	EnableDisposableVMForTest(t)
	tag := strings.TrimSpace(diskencrypt.TestEnvValue("AMASTAN_TEST_PRODUCT_IMAGE_TAG"))
	if tag == "" {
		tag = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	}
	rel := filepath.Join(t.TempDir(), "release.env")
	body := "AMASTAN_PRODUCT_IMAGE_TAG=" + tag + "\n" +
		"GOBLIN_CONTROL_IMAGE=goblin-control:05f7252\n" +
		"GOBLIN_RUNNER_IMAGE=goblin-runner:05f7252\n"
	if err := os.WriteFile(rel, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_RELEASE_ENV_FORCE", rel)
}

// AssertRepoDotenvAbsent fails if the product repo checkout has a .env at repo root.
func AssertRepoDotenvAbsent(t *testing.T, repo string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(repo, ".env")); err == nil {
		t.Fatalf("repo checkout must not have %s/.env for this test (remove or rename it)", repo)
	}
}
