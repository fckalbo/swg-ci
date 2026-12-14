package breakglass

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func testHostEnv(t *testing.T) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	dir := t.TempDir()
	akDir := filepath.Join(dir, "authorized_keys")
	t.Setenv("AMASTAN_BREAKGLASS_STATE_DIR", dir)
	t.Setenv("AMASTAN_BREAKGLASS_AUDIT", filepath.Join(dir, "audit.log"))
	t.Setenv("AMASTAN_BREAKGLASS_SSH_CTL", filepath.Join(dir, "ssh.ctl"))
	t.Setenv("AMASTAN_BREAKGLASS_AUTHORIZED_KEYS_DIR", akDir)
	t.Setenv("AMASTAN_BREAKGLASS_AUTHORIZED_KEYS", filepath.Join(akDir, SupportSSHUser))
	t.Setenv("AMASTAN_BREAKGLASS_APPLIANCE_ID", "dep-testbox")
	t.Setenv("AMASTAN_BREAKGLASS_MGMT_IP", "10.0.2.15")
}

func writePEMEd25519Keypair(t *testing.T, dir string) (privPath, pubPath string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(dir, "vendor.pem")
	pubPath = filepath.Join(dir, "vendor.pub")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	return privPath, pubPath
}

func validBundle(applianceID string) *Bundle {
	now := time.Now().UTC()
	return &Bundle{
		Version:       BundleVersion,
		ApplianceID:   applianceID,
		CaseID:        "CASE-100",
		SupportPubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFrXwXOQ9EPhdW3sThw6HqGZ0+J5Ad3VNQvGGKhXvBwy support@test",
		NotBefore:     now.Add(-time.Minute).Format(time.RFC3339),
		NotAfter:      now.Add(2 * time.Hour).Format(time.RFC3339),
		IssuedAt:      now.Format(time.RFC3339),
		Nonce:         "nonce-0123456789abcdef",
	}
}

func writeSignedBundle(t *testing.T, dir, privPath string, b *Bundle) string {
	t.Helper()
	sig, err := SignBundle(b, privPath)
	if err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "bundle.json")
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		raw, _ = b.CanonicalBytes()
		if err := os.WriteFile(jsonPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		_ = raw
	}
	cb, _ := b.CanonicalBytes()
	if err := os.WriteFile(jsonPath, cb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteDetachedSignature(SigPathForBundle(jsonPath), sig); err != nil {
		t.Fatal(err)
	}
	return jsonPath
}

func TestSignatureValidInvalid(t *testing.T) {
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	b := validBundle("dep-testbox")
	jsonPath := writeSignedBundle(t, dir, priv, b)
	sig, err := LoadDetachedSignature(SigPathForBundle(jsonPath))
	if err != nil {
		t.Fatal(err)
	}
	vpub, err := LoadVendorPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyBundleSignature(b, sig, vpub); err != nil {
		t.Fatal(err)
	}
	badSig := make([]byte, ed25519.SignatureSize)
	if err := VerifyBundleSignature(b, badSig, vpub); err == nil {
		t.Fatal("expected invalid sig")
	}
}

func TestInstallHappyPathAndAuthorizedKeysLine(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	b := validBundle("dep-testbox")
	jsonPath := writeSignedBundle(t, dir, priv, b)
	line, err := AuthorizedKeysLine(b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "restrict,pty,expiry-time=") || !strings.Contains(line, `Z"`) {
		t.Fatalf("line=%q", line)
	}
	if err := InstallBundle(jsonPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	ak, err := os.ReadFile(ResolveAuthorizedKeysPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ak), "restrict,pty,expiry-time=") {
		t.Fatalf("ak=%q", ak)
	}
}

func TestWrongAppliance(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	b := validBundle("dep-other")
	jsonPath := writeSignedBundle(t, dir, priv, b)
	if err := InstallBundle(jsonPath, time.Now()); err != RefuseWrongAppliance {
		t.Fatalf("err=%v", err)
	}
}

func TestExpiredNotYetValidTooLong(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	now := time.Now().UTC()

	bExp := validBundle("dep-testbox")
	bExp.NotBefore = now.Add(-48 * time.Hour).Format(time.RFC3339)
	bExp.NotAfter = now.Add(-1 * time.Hour).Format(time.RFC3339)
	if err := InstallBundle(writeSignedBundle(t, dir, priv, bExp), now); err != RefuseExpired {
		t.Fatalf("expired err=%v", err)
	}

	bEarly := validBundle("dep-testbox")
	bEarly.NotBefore = now.Add(2 * time.Hour).Format(time.RFC3339)
	bEarly.NotAfter = now.Add(4 * time.Hour).Format(time.RFC3339)
	bEarly.Nonce = "nonce-0123456789abcde2"
	if err := InstallBundle(writeSignedBundle(t, dir, priv, bEarly), now); err != RefuseNotYetValid {
		t.Fatalf("not yet err=%v", err)
	}

	bLong := validBundle("dep-testbox")
	bLong.NotBefore = now.Format(time.RFC3339)
	bLong.NotAfter = now.Add(80 * time.Hour).Format(time.RFC3339)
	bLong.Nonce = "nonce-0123456789abcde3"
	if err := ValidateBundleFields(bLong); err != RefuseWindowTooLong {
		t.Fatalf("long err=%v", err)
	}
}

func TestReplayedNonce(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	b := validBundle("dep-testbox")
	jsonPath := writeSignedBundle(t, dir, priv, b)
	if err := InstallBundle(jsonPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	_ = Revoke()
	if err := InstallBundle(jsonPath, time.Now()); err != RefuseReplayedNonce {
		t.Fatalf("err=%v", err)
	}
}

func TestNonEd25519SupportKey(t *testing.T) {
	b := validBundle("dep-testbox")
	b.SupportPubkey = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC7vbqajDhA4Qj4NjA4J9l7l2H2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2m2 root"
	if err := ValidateBundleFields(b); err != RefuseBadSupportKey {
		t.Fatalf("err=%v", err)
	}
}

func TestNoVendorKeyRefused(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, _ := writePEMEd25519Keypair(t, dir)
	b := validBundle("dep-testbox")
	jsonPath := writeSignedBundle(t, dir, priv, b)
	if err := InstallBundle(jsonPath, time.Now()); err != RefuseNoVendorKey {
		t.Fatalf("err=%v", err)
	}
}

func TestExpireAndRevokeCloseSSH(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	now := time.Now().UTC()
	b := validBundle("dep-testbox")
	b.NotBefore = now.Add(-time.Minute).Format(time.RFC3339)
	b.NotAfter = now.Add(time.Minute).Format(time.RFC3339)
	jsonPath := writeSignedBundle(t, dir, priv, b)
	if err := InstallBundle(jsonPath, now); err != nil {
		t.Fatal(err)
	}
	if err := Revoke(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ResolveAuthorizedKeysPath()); !os.IsNotExist(err) {
		t.Fatalf("authorized_keys still present")
	}
	ctl, _ := os.ReadFile(ResolveSSHControlLog())
	for _, need := range []string{"mask", "ssh.socket", "ssh.service"} {
		if !strings.Contains(string(ctl), need) {
			t.Fatalf("ctl=%q missing %s", ctl, need)
		}
	}
}

func TestJournalLoginAudit(t *testing.T) {
	testHostEnv(t)
	AuditSSHLoginsFromBytes([]byte("Nov 17 10:00:00 host sshd[1]: Accepted publickey for amastan-support from 10.0.0.1"))
	lines, err := ReadRecentAuditLines(5)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ln := range lines {
		if strings.Contains(ln, "support-ssh-login") {
			found = true
		}
	}
	if !found {
		t.Fatal(lines)
	}
}
