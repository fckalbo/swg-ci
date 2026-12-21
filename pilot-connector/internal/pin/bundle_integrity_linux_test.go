//go:build linux

package pin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L1 parity row 5: the pin is taken from bundle files only an administrator can change.
// On Windows that is Program Files' ACL. On Linux the check only refused group/other-writable
// files (gap row 5): a symlink, a file owned by an ordinary user, or a bundle directory others can
// write passed. The Linux rule: plain files, owned by root (or by the agent's own user, which is
// root in service), not writable by group or other, in a directory owned the same way that others
// cannot write.

func writeBundle(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{BundleCAFile, BundleBoxKeyFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func bundleDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLinuxBundleAcceptsPlainOwnerFilesInAnOwnerDir(t *testing.T) {
	dir := bundleDir(t)
	writeBundle(t, dir)
	if err := AssertBundleFilesSecure(dir); err != nil {
		t.Fatalf("a 0644 bundle in a 0755 dir of this user must pass: %v", err)
	}
}

func TestLinuxBundleRefusesASymlinkedFile(t *testing.T) {
	dir := bundleDir(t)
	writeBundle(t, dir)
	other := filepath.Join(t.TempDir(), "elsewhere.pem")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, BundleBoxKeyFile)
	_ = os.Remove(key)
	if err := os.Symlink(other, key); err != nil {
		t.Fatal(err)
	}
	if err := AssertBundleFilesSecure(dir); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a symlinked bundle file must be refused, got %v", err)
	}
}

func TestLinuxBundleRefusesAFileNotOwnedByRoot(t *testing.T) {
	dir := bundleDir(t)
	writeBundle(t, dir)
	old := trustedOwner
	t.Cleanup(func() { trustedOwner = old })
	trustedOwner = func(uid uint32) bool { return uid == 0 } // as in the root service
	if os.Geteuid() == 0 {
		t.Skip("the files are root's when the test runs as root")
	}
	if err := AssertBundleFilesSecure(dir); err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("a bundle file owned by an ordinary user must be refused by the root service, got %v", err)
	}
}

func TestLinuxBundleRefusesADirectoryOthersCanWrite(t *testing.T) {
	dir := bundleDir(t)
	writeBundle(t, dir)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := AssertBundleFilesSecure(dir); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("a bundle directory others can write must be refused, got %v", err)
	}
}

func TestLinuxBundleRefusesAGroupWritableFile(t *testing.T) {
	dir := bundleDir(t)
	writeBundle(t, dir)
	if err := os.Chmod(filepath.Join(dir, BundleCAFile), 0o664); err != nil {
		t.Fatal(err)
	}
	if err := AssertBundleFilesSecure(dir); err == nil {
		t.Fatal("a group-writable bundle file must be refused")
	}
}

func TestLinuxAssertFileSecureCoversOtherBundleFiles(t *testing.T) {
	dir := bundleDir(t)
	path := filepath.Join(dir, "appliance-address.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AssertFileSecure(path); err != nil {
		t.Fatalf("plain owner file: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := AssertFileSecure(path); err == nil {
		t.Fatal("a world-writable bundle file must be refused")
	}
}
