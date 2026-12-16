package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeExec writes an executable shell script.
func writeExec(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func TestBinCosignIsThePinnedImagePath(t *testing.T) {
	// packaging/image/scripts/00c-install-cosign.sh installs here (tests/scripts/test_w4u_release_key_image.py
	// checks the script and this constant agree).
	if BinCosign != "/usr/local/bin/cosign" {
		t.Fatalf("BinCosign = %q", BinCosign)
	}
}

// The old verifier ran scripts/release/verify-release-signature.sh found from the working directory, then
// cosign from PATH. amastan-priv is root and keeps the caller's working directory: a script planted there
// decided the signature check and ran as root. Neither may run now.
func TestCosignVerifyNeverUsesWorkingDirOrPath(t *testing.T) {
	tmp := t.TempDir()
	marker := filepath.Join(tmp, "planted-ran")
	writeExec(t, filepath.Join(tmp, "scripts/release/verify-release-signature.sh"), "touch "+marker+"\nexit 0\n")
	writeExec(t, filepath.Join(tmp, "pathbin/cosign"), "touch "+marker+"\nexit 0\n")
	t.Setenv("PATH", filepath.Join(tmp, "pathbin")+":"+os.Getenv("PATH"))
	chdir(t, tmp)
	for _, f := range []string{"key.pub", "manifest.json", "manifest.json.sig"} {
		if err := os.WriteFile(filepath.Join(tmp, f), []byte("not a real "+f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	key, art, sig := filepath.Join(tmp, "key.pub"), filepath.Join(tmp, "manifest.json"), filepath.Join(tmp, "manifest.json.sig")

	missing := filepath.Join(tmp, "absent", "cosign")
	err := cosignVerifyBlob(missing, key, art, sig)
	if err == nil || !strings.Contains(err.Error(), "cosign missing at "+missing) {
		t.Fatalf("missing cosign must refuse, got %v", err)
	}
	// Production wiring: the fixed BinCosign. On a host without it this refuses as missing; where it
	// exists (CI installs the pinned cosign there) real cosign rejects the garbage signature.
	if err := DefaultDeps().CosignVerify(key, art, sig); err == nil {
		t.Fatal("DefaultDeps verify accepted a garbage signature")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a verifier from the working directory or PATH ran")
	}
}

func TestCosignVerifyRefusesRelativeBinary(t *testing.T) {
	tmp := t.TempDir()
	writeExec(t, filepath.Join(tmp, "cosign"), "exit 0\n")
	chdir(t, tmp)
	if err := cosignVerifyBlob("cosign", "k", "a", "s"); err == nil || !strings.Contains(err.Error(), "must be absolute") {
		t.Fatalf("relative cosign path must refuse, got %v", err)
	}
	if err := cosignVerifyBlob("./cosign", "k", "a", "s"); err == nil {
		t.Fatal("./cosign must refuse")
	}
}

func TestCosignVerifyArgsEnvAndExitCode(t *testing.T) {
	tmp := t.TempDir()
	argsOut := filepath.Join(tmp, "args")
	envOut := filepath.Join(tmp, "env")
	ok := filepath.Join(tmp, "ok", "cosign")
	writeExec(t, ok, "printf '%s\\n' \"$@\" >"+argsOut+"\nenv >"+envOut+"\nexit 0\n")
	bad := filepath.Join(tmp, "bad", "cosign")
	writeExec(t, bad, "echo 'Error: invalid signature' >&2\nexit 1\n")
	t.Setenv("COSIGN_EXPERIMENTAL", "1")
	t.Setenv("SIGSTORE_REKOR_URL", "https://example.invalid")

	if err := cosignVerifyBlob(ok, "/k.pub", "/b/manifest.json", "/b/manifest.json.sig"); err != nil {
		t.Fatalf("exit 0 must verify: %v", err)
	}
	got, _ := os.ReadFile(argsOut)
	want := "verify-blob\n--key\n/k.pub\n--signature\n/b/manifest.json.sig\n--insecure-ignore-tlog=true\n/b/manifest.json\n"
	if string(got) != want {
		t.Fatalf("cosign args:\n%s\nwant:\n%s", got, want)
	}
	env, _ := os.ReadFile(envOut)
	for _, leak := range []string{"COSIGN_EXPERIMENTAL", "SIGSTORE_REKOR_URL"} {
		if strings.Contains(string(env), leak) {
			t.Fatalf("cosign inherited %s:\n%s", leak, env)
		}
	}
	if !strings.Contains(string(env), "PATH=/usr/sbin:/usr/bin:/sbin:/bin") {
		t.Fatalf("cosign PATH not fixed:\n%s", env)
	}

	err := cosignVerifyBlob(bad, "/k.pub", "/b/manifest.json", "/b/manifest.json.sig")
	if err == nil || !strings.Contains(err.Error(), "invalid signature") {
		t.Fatalf("exit 1 must refuse with cosign's message, got %v", err)
	}
}
