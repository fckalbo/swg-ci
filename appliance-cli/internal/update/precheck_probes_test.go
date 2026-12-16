package update

// W4-U: SharedPreCheck probes as they run on a built appliance (amastan-priv, root, scrubbed
// environment, host filesystem). Every probe is the production one from DefaultDeps(); only the
// test-gated seams (diskencrypt.ResolveTestEnv: live root, runtime.env, edition, docker binary)
// point it at a temporary tree. Plain environment variables must never steer a probe.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const communityComposeCmdForTest = "docker compose -p amastan-community -f docker-compose.yml -f compose/layout/standard.yml -f compose/layout/lite.yml --profile appliance"

// probeRoot activates the test-gated seams and returns a fake host root.
func probeRoot(t *testing.T) string {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(marker, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	root := t.TempDir()
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_INSTALL_ROOT", "")
	t.Setenv("AMASTAN_RUNTIME_ENV_FORCE", filepath.Join(root, "etc/amastan/runtime.env"))
	t.Setenv("AMASTAN_EDITION_FILE", filepath.Join(root, "etc/amastan/edition"))
	t.Setenv("AMASTAN_RELEASE_ENV_FORCE", filepath.Join(root, "etc/amastan/release.env"))
	t.Setenv("AMASTAN_DOCKER_BIN", "")
	for _, k := range []string{"BACKUP_DIRECTORY", "SWG_LICENSE_ACTIVE_PATH", "SWG_CERTS_DIR", "SWG_LAYOUT",
		"DASHBOARD_ENVOY_A_ADMIN", "DASHBOARD_ENVOY_B_ADMIN"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	return root
}

func writeProbeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func writeRuntimeEnv(t *testing.T, root string, lines ...string) {
	t.Helper()
	writeProbeFile(t, filepath.Join(root, "etc/amastan/runtime.env"), strings.Join(lines, "\n")+"\n", 0o644)
}

// fakeDocker installs a docker stand-in (AMASTAN_DOCKER_BIN) that records its argv and prints out.
func fakeDocker(t *testing.T, stdout string, exit int) (argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'" + argsFile + "'\n"
	if exit != 0 {
		script += "echo 'Error response from daemon: get x: no such volume' >&2\nexit 1\n"
	} else {
		script += "printf '%s\\n' '" + stdout + "'\n"
	}
	bin := filepath.Join(dir, "docker")
	writeProbeFile(t, bin, script, 0o755)
	t.Setenv("AMASTAN_DOCKER_BIN", bin)
	return argsFile
}

func readArgs(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// 1. Backups live in the compose named volume <project>_backup_data, found with docker volume inspect.
func TestBackupProbeReadsComposeBackupVolume(t *testing.T) {
	for _, tc := range []struct{ name, cmd, wantVol string }{
		{"community", communityComposeCmdForTest, "amastan-community_backup_data"},
		{"lab", "docker compose -p swg-project -f docker-compose.yml --profile appliance", "swg-project_backup_data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := probeRoot(t)
			writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+tc.cmd, "SWG_LAYOUT=lite")
			vol := filepath.Join(t.TempDir(), "volumes", tc.wantVol, "_data")
			backup := filepath.Join(vol, "swg-backup-20261215T115500Z-admin.json.gz")
			want := time.Now().Add(-5 * time.Minute).Truncate(time.Second)
			writeBackup(t, backup, `{"version":1,"created_at":"`+want.UTC().Format("2006-01-02T15:04:05.000000+00:00")+`"}`, want)
			// Not a backup: never counted, however new.
			writeProbeFile(t, filepath.Join(vol, "box-private.pem"), "k", 0o600)
			argsFile := fakeDocker(t, vol, 0)

			at, ok, err := DefaultDeps().LatestBackupAt()
			if err != nil || !ok {
				t.Fatalf("backup probe: ok=%v err=%v (want the backup in %s)", ok, err, vol)
			}
			if !at.Equal(want) {
				t.Fatalf("backup time %v, want %v", at, want)
			}
			if got, wantArgs := readArgs(t, argsFile), "volume inspect --format {{.Mountpoint}} "+tc.wantVol; got != wantArgs {
				t.Fatalf("docker argv %q, want %q", got, wantArgs)
			}
		})
	}
}

// 2. Plain BACKUP_DIRECTORY must not choose the folder; no volume (or no compose project) refuses.
func TestBackupProbeIgnoresBackupDirectoryEnvAndFailsClosed(t *testing.T) {
	spoof := t.TempDir()
	writeProbeFile(t, filepath.Join(spoof, "swg-backup-20261215T120000Z-x.json.gz"), "gz", 0o600)

	t.Run("no_volume", func(t *testing.T) {
		root := probeRoot(t)
		t.Setenv("BACKUP_DIRECTORY", spoof)
		writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest)
		fakeDocker(t, "", 1)
		if _, ok, err := DefaultDeps().LatestBackupAt(); err == nil || ok {
			t.Fatalf("missing backup volume must refuse; ok=%v err=%v", ok, err)
		}
	})
	t.Run("no_compose_project", func(t *testing.T) {
		root := probeRoot(t)
		t.Setenv("BACKUP_DIRECTORY", spoof)
		writeRuntimeEnv(t, root, "SWG_LAYOUT=lite")
		fakeDocker(t, spoof, 0)
		if _, ok, err := DefaultDeps().LatestBackupAt(); err == nil || ok {
			t.Fatalf("runtime.env without SWG_COMPOSE_CMD must refuse; ok=%v err=%v", ok, err)
		}
	})
	t.Run("relative_mountpoint", func(t *testing.T) {
		root := probeRoot(t)
		writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest)
		fakeDocker(t, "relative/_data", 0)
		if _, ok, err := DefaultDeps().LatestBackupAt(); err == nil || ok {
			t.Fatalf("relative mountpoint must refuse; ok=%v err=%v", ok, err)
		}
	})
	t.Run("symlinked_backup_not_counted", func(t *testing.T) {
		root := probeRoot(t)
		writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest)
		vol := t.TempDir()
		if err := os.Symlink(filepath.Join(spoof, "swg-backup-20261215T120000Z-x.json.gz"),
			filepath.Join(vol, "swg-backup-20261215T120000Z-y.json.gz")); err != nil {
			t.Fatal(err)
		}
		fakeDocker(t, vol, 0)
		if _, ok, err := DefaultDeps().LatestBackupAt(); err != nil || ok {
			t.Fatalf("a symlink is not a backup; ok=%v err=%v", ok, err)
		}
	})
}

// --- licence ---

const testLicenceKid = "amastan-2026-1"

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mintToken(t *testing.T, priv ed25519.PrivateKey, kid string, payload map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": "Ed25519", "kid": kid, "typ": "SWG-LIC"})
	body, _ := json.Marshal(payload)
	sig := ed25519.Sign(priv, body)
	return "SWG-LIC-v2." + b64(hdr) + "." + b64(body) + "." + b64(sig)
}

func installKeyring(t *testing.T, root, kid string, pub ed25519.PublicKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "opt/amastan/config/license/keyring", kid+".pub")
	writeProbeFile(t, p, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), 0o644)
	if got := filepath.Join(stackenv.InstallRoot(), "config/license/keyring", kid+".pub"); got != p {
		t.Fatalf("install root seam: %s != %s", got, p)
	}
}

func communityLicenceRoot(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	root := probeRoot(t)
	writeProbeFile(t, filepath.Join(root, "etc/amastan/edition"), "community\n", 0o644)
	writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest, "SWG_LAYOUT=lite",
		"SWG_LICENSE_KEY_FILE=/etc/amastan/swg-license.key")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	installKeyring(t, root, testLicenceKid, pub)
	return root, priv
}

func licencePayload() map[string]any {
	now := time.Now().Unix()
	return map[string]any{"lic_id": "lic-test", "deployment_id": "default", "issued_at": now - 60,
		"expires_at": now + 86400*365, "jti": "jti-1", "pack_type": "community-standard"}
}

// 3. Lite ships no licence: honest n/a, not a refusal.
func TestLicenceProbeLiteIsNotApplicable(t *testing.T) {
	root := probeRoot(t)
	writeProbeFile(t, filepath.Join(root, "etc/amastan/edition"), "lite\n", 0o644)
	writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest, "SWG_LAYOUT=lite")
	ok, detail := DefaultDeps().LicenceOK()
	if !ok || !strings.HasPrefix(detail, "n/a") {
		t.Fatalf("lite licence: ok=%v detail=%q, want n/a", ok, detail)
	}
}

// 4. Community: the shipped token in /etc/amastan/swg-license.key must verify against the host keyring.
func TestLicenceProbeCommunityVerifiesShippedToken(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		root, priv := communityLicenceRoot(t)
		writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"),
			mintToken(t, priv, testLicenceKid, licencePayload())+"\n", 0o640)
		if ok, detail := DefaultDeps().LicenceOK(); !ok {
			t.Fatalf("valid shipped token refused: %s", detail)
		}
	})
	refuse := map[string]func(t *testing.T, root string, priv ed25519.PrivateKey){
		"missing_token_env_spoof": func(t *testing.T, root string, _ ed25519.PrivateKey) {
			spoof := filepath.Join(t.TempDir(), "active.token")
			writeProbeFile(t, spoof, "anything", 0o600)
			t.Setenv("SWG_LICENSE_ACTIVE_PATH", spoof)
		},
		"tampered_payload": func(t *testing.T, root string, priv ed25519.PrivateKey) {
			tok := mintToken(t, priv, testLicenceKid, licencePayload())
			parts := strings.Split(tok, ".")
			p := licencePayload()
			p["max_users"] = 5000
			body, _ := json.Marshal(p)
			parts[2] = b64(body)
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"), strings.Join(parts, "."), 0o640)
		},
		"other_signer": func(t *testing.T, root string, _ ed25519.PrivateKey) {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"),
				mintToken(t, other, testLicenceKid, licencePayload()), 0o640)
		},
		"unknown_kid": func(t *testing.T, root string, priv ed25519.PrivateKey) {
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"),
				mintToken(t, priv, "amastan-2099-9", licencePayload()), 0o640)
		},
		"lab_kid": func(t *testing.T, root string, priv ed25519.PrivateKey) {
			pub := priv.Public().(ed25519.PublicKey)
			installKeyring(t, root, "test", pub)
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"),
				mintToken(t, priv, "test", licencePayload()), 0o640)
		},
		"path_kid": func(t *testing.T, root string, priv ed25519.PrivateKey) {
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"),
				mintToken(t, priv, "../keyring/"+testLicenceKid, licencePayload()), 0o640)
		},
		"dev_token": func(t *testing.T, root string, _ ed25519.PrivateKey) {
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"),
				"AMASTAN_DEV_COMMUNITY_TOKEN=1\npack=community-standard\n", 0o640)
		},
		"empty_token": func(t *testing.T, root string, _ ed25519.PrivateKey) {
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"), "\n", 0o640)
		},
		"no_edition": func(t *testing.T, root string, priv ed25519.PrivateKey) {
			writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"),
				mintToken(t, priv, testLicenceKid, licencePayload()), 0o640)
			_ = os.Remove(filepath.Join(root, "etc/amastan/edition"))
		},
	}
	for name, setup := range refuse {
		t.Run(name, func(t *testing.T) {
			root, priv := communityLicenceRoot(t)
			setup(t, root, priv)
			if ok, detail := DefaultDeps().LicenceOK(); ok {
				t.Fatalf("%s: licence accepted (%s), want refuse", name, detail)
			}
		})
	}
}

// --- CA ---

func writeCA(t *testing.T, path string, isCA bool, notBefore, notAfter time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Amastan test CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	writeProbeFile(t, path, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o644)
}

// 5. The appliance CA is <install root>/certs/ca.crt (cert-rotator ./certs:/certs); it must be a
// currently valid CA certificate, not merely a non-empty file.
func TestCAProbeChecksApplianceCAOnHost(t *testing.T) {
	now := time.Now()
	t.Run("valid", func(t *testing.T) {
		root := probeRoot(t)
		writeCA(t, filepath.Join(root, "opt/amastan/certs/ca.crt"), true, now.Add(-time.Hour), now.Add(365*24*time.Hour))
		if ok, detail := DefaultDeps().CAOK(); !ok {
			t.Fatalf("valid appliance CA refused: %s", detail)
		}
	})
	refuse := map[string]func(t *testing.T, root string){
		"garbage_everywhere": func(t *testing.T, root string) {
			for _, p := range []string{"opt/amastan/certs/ca.crt", "certs/ca.crt"} {
				writeProbeFile(t, filepath.Join(root, p), "not a certificate\n", 0o644)
			}
		},
		"env_spoof_only": func(t *testing.T, root string) {
			d := t.TempDir()
			writeCA(t, filepath.Join(d, "ca.crt"), true, now.Add(-time.Hour), now.Add(time.Hour))
			t.Setenv("SWG_CERTS_DIR", d)
		},
		"container_path_only": func(t *testing.T, root string) {
			writeCA(t, filepath.Join(root, "certs/ca.crt"), true, now.Add(-time.Hour), now.Add(time.Hour))
		},
		"expired": func(t *testing.T, root string) {
			writeCA(t, filepath.Join(root, "opt/amastan/certs/ca.crt"), true, now.Add(-48*time.Hour), now.Add(-time.Hour))
		},
		"not_a_ca": func(t *testing.T, root string) {
			writeCA(t, filepath.Join(root, "opt/amastan/certs/ca.crt"), false, now.Add(-time.Hour), now.Add(time.Hour))
		},
		"symlink": func(t *testing.T, root string) {
			real := filepath.Join(t.TempDir(), "ca.crt")
			writeCA(t, real, true, now.Add(-time.Hour), now.Add(time.Hour))
			if err := os.MkdirAll(filepath.Join(root, "opt/amastan/certs"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, filepath.Join(root, "opt/amastan/certs/ca.crt")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range refuse {
		t.Run(name, func(t *testing.T) {
			root := probeRoot(t)
			setup(t, root)
			if ok, detail := DefaultDeps().CAOK(); ok {
				t.Fatalf("%s: CA accepted (%s), want refuse", name, detail)
			}
		})
	}
}

// 6. Edge readiness: fixed host-loopback endpoints (compose publishes sidecar-a 127.0.0.1:8010 and
// envoy-a read-only admin 127.0.0.1:9901); plain env cannot move them; only a 200 counts.
func TestEdgeReadyFixedLoopbackAndExact200(t *testing.T) {
	_ = probeRoot(t)
	t.Setenv("DASHBOARD_ENVOY_A_ADMIN", "http://192.0.2.1:1")
	t.Setenv("DASHBOARD_ENVOY_B_ADMIN", "http://192.0.2.1:2")
	if got := envoyAReadyURL(); got != "http://127.0.0.1:9901/ready" {
		t.Fatalf("envoy-a ready URL %q follows the environment", got)
	}
	if got := envoyBReadyURL(); got != "http://127.0.0.1:9902/ready" {
		t.Fatalf("envoy-b ready URL %q follows the environment", got)
	}
	ok200 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("LIVE\n"))
	}))
	defer ok200.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, ok200.URL+"/ready", http.StatusFound)
	}))
	defer redirect.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	if !httpOK(client, ok200.URL+"/ready") {
		t.Fatal("200 LIVE must count as ready")
	}
	if httpOK(client, redirect.URL+"/ready") {
		t.Fatal("a redirect must not count as ready")
	}
}

// 7. HA peer: layout comes from runtime.env only (never plain SWG_LAYOUT); Lite/Standard are n/a
// (envoy-b is ha-only there); an unreadable or unknown layout refuses.
func TestHAPeerProbeReadsRuntimeEnvOnly(t *testing.T) {
	t.Run("env_spoof_without_runtime_env", func(t *testing.T) {
		_ = probeRoot(t)
		t.Setenv("SWG_LAYOUT", "lite")
		if ok, detail := DefaultDeps().HAPeerOK(); ok {
			t.Fatalf("plain SWG_LAYOUT accepted without runtime.env: %s", detail)
		}
	})
	for _, layout := range []string{"lite", "standard"} {
		t.Run(layout, func(t *testing.T) {
			root := probeRoot(t)
			writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest, "SWG_LAYOUT="+layout)
			if ok, detail := DefaultDeps().HAPeerOK(); !ok || detail != "n/a" {
				t.Fatalf("%s: ok=%v detail=%q", layout, ok, detail)
			}
		})
	}
	t.Run("unknown_layout", func(t *testing.T) {
		root := probeRoot(t)
		writeRuntimeEnv(t, root, "SWG_LAYOUT=bogus")
		t.Setenv("SWG_LAYOUT", "lite")
		if ok, detail := DefaultDeps().HAPeerOK(); ok {
			t.Fatalf("unknown layout accepted: %s", detail)
		}
	})
}

// 8. release.env: replace only AMASTAN_PRODUCT_IMAGE_TAG and AMASTAN_RELEASE_VERSION; keep the rest.
func TestWriteReleaseEnvKeepsOtherKeys(t *testing.T) {
	root := probeRoot(t)
	path := filepath.Join(root, "etc/amastan/release.env")
	writeProbeFile(t, path, strings.Join([]string{
		"# written by write-release-env-from-manifest.sh",
		"AMASTAN_PRODUCT_IMAGE_TAG=oldref",
		"AMASTAN_RELEASE_VERSION=r1.0.7",
		"GOBLIN_CONTROL_IMAGE=goblin-control:0123abc",
		"GOBLIN_RUNNER_IMAGE=goblin-runner:0123abc",
		"GOBLIN_VENDORED_COMMIT=0123abcdef",
		"",
	}, "\n"), 0o644)
	if err := writeReleaseEnvAtomic(&Manifest{GitRef: "newref", ReleaseVersion: "r1.1.0"}); err != nil {
		t.Fatal(err)
	}
	vars, err := stackenv.LoadReleaseEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"AMASTAN_PRODUCT_IMAGE_TAG": "newref", "AMASTAN_RELEASE_VERSION": "r1.1.0",
		"GOBLIN_CONTROL_IMAGE": "goblin-control:0123abc", "GOBLIN_RUNNER_IMAGE": "goblin-runner:0123abc",
		"GOBLIN_VENDORED_COMMIT": "0123abcdef",
	}
	for k, v := range want {
		if vars[k] != v {
			t.Fatalf("%s=%q, want %q (release.env lost or kept a stale key)", k, vars[k], v)
		}
	}
	body, _ := os.ReadFile(path)
	if strings.Count(string(body), "AMASTAN_PRODUCT_IMAGE_TAG=") != 1 || strings.Count(string(body), "AMASTAN_RELEASE_VERSION=") != 1 {
		t.Fatalf("duplicate release keys:\n%s", body)
	}
	if !strings.Contains(string(body), "# written by write-release-env-from-manifest.sh\n") {
		t.Fatalf("comment lost:\n%s", body)
	}

	// An image built without --release-version has no AMASTAN_RELEASE_VERSION line: append it.
	writeProbeFile(t, path, "AMASTAN_PRODUCT_IMAGE_TAG=oldref\nGOBLIN_CONTROL_IMAGE=goblin-control:x\n", 0o644)
	if err := writeReleaseEnvAtomic(&Manifest{GitRef: "newref", ReleaseVersion: "r1.1.0"}); err != nil {
		t.Fatal(err)
	}
	vars, err = stackenv.LoadReleaseEnv()
	if err != nil {
		t.Fatal(err)
	}
	if vars["AMASTAN_RELEASE_VERSION"] != "r1.1.0" || vars["GOBLIN_CONTROL_IMAGE"] != "goblin-control:x" || vars["AMASTAN_PRODUCT_IMAGE_TAG"] != "newref" {
		t.Fatalf("append case: %v", vars)
	}

	// No release.env at all: refuse rather than write a file without the Goblin pins.
	_ = os.Remove(path)
	if err := writeReleaseEnvAtomic(&Manifest{GitRef: "newref", ReleaseVersion: "r1.1.0"}); err == nil {
		t.Fatal("missing release.env must refuse")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("release.env created from nothing")
	}
}

// 9. docker load runs /usr/bin/docker, never a docker found on PATH (amastan-priv runs as root).
func TestDockerLoadNeverUsesPath(t *testing.T) {
	diskencrypt.ClearDisposableMarkerOverrideForTest()
	if diskencrypt.TestOverridesActive() {
		t.Skip("a real disposable-VM marker is present; the production path cannot be isolated here")
	}
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	writeProbeFile(t, filepath.Join(dir, "docker"), "#!/bin/sh\ntouch '"+ran+"'\nexit 0\n", 0o755)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	err := DefaultDeps().DockerLoad(filepath.Join(dir, "does-not-exist.tar"))
	if _, statErr := os.Stat(ran); statErr == nil {
		t.Fatal("docker load ran the docker found on PATH")
	}
	if err == nil {
		t.Fatal("docker load of a missing tar must fail")
	}
}
