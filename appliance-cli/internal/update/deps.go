package update

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// Deps holds injectable host/side effects. Production uses DefaultDeps().
// Tests set fields on a copy — never product env switches (rule 9).
type Deps struct {
	FreeBytes        func(mount string) (uint64, error)
	CosignVerify     func(keyPath, artifactPath, sigPath string) error
	EdgeReady        func() (bool, error)
	LatestBackupAt   func() (time.Time, bool, error) // ok=false → no backup
	CAOK             func() (bool, string)
	LicenceOK        func() (bool, string)
	HAPeerOK         func() (bool, string) // true when N/A or peer healthy
	InstalledEdition func() (string, error)
	InstalledVersion func() (string, error)
	DockerLoad       func(imageTar string) error
	StackRestart     func() error
	Now              func() time.Time
	After            func(d time.Duration) <-chan time.Time
}

// DefaultDeps returns production wiring for every SharedPreCheck probe.
// Probes that cannot run refuse via PreCheck (fail closed) — never nil.
func DefaultDeps() Deps {
	return Deps{
		FreeBytes: freeBytesStatfs,
		CosignVerify: func(keyPath, artifactPath, sigPath string) error {
			return cosignVerifyBlob(BinCosign, keyPath, artifactPath, sigPath)
		},
		EdgeReady:        localhostEdgeReady,
		LatestBackupAt:   probeLatestBackupAt,
		CAOK:             probeCAOK,
		LicenceOK:        probeLicenceOK,
		HAPeerOK:         probeHAPeerOK,
		InstalledEdition: installedEdition,
		InstalledVersion: installedReleaseVersion,
		DockerLoad:       dockerLoadTar,
		StackRestart:     func() error { return fmt.Errorf("update: stack restart requires amastan-priv") },
		Now:              time.Now,
		After:            time.After,
	}
}

func localhostEdgeReady() (bool, error) {
	// Operator edge_ready fact: local Envoy /ready plus process /health (loopback only).
	client := &http.Client{Timeout: 2 * time.Second}
	healthOK := false
	resp, err := client.Get("http://127.0.0.1:8010/health")
	if err == nil {
		_ = resp.Body.Close()
		healthOK = resp.StatusCode == 200
	}
	envoyOK := httpOK(client, envoyAReadyURL())
	if !healthOK || !envoyOK {
		return false, nil
	}
	return true, nil
}

func envoyAReadyURL() string {
	base := strings.TrimSpace(os.Getenv("DASHBOARD_ENVOY_A_ADMIN"))
	if base == "" {
		// Host-side published admin (compose DNS unavailable outside the network).
		base = "http://127.0.0.1:9901"
	}
	return strings.TrimRight(base, "/") + "/ready"
}

func envoyBReadyURL() string {
	base := strings.TrimSpace(os.Getenv("DASHBOARD_ENVOY_B_ADMIN"))
	if base == "" {
		base = "http://127.0.0.1:9902"
	}
	return strings.TrimRight(base, "/") + "/ready"
}

func httpOK(client *http.Client, url string) bool {
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func probeLatestBackupAt() (time.Time, bool, error) {
	dir := strings.TrimSpace(os.Getenv("BACKUP_DIRECTORY"))
	if dir == "" {
		dir = "/var/lib/swg-backups"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("backup directory unreadable: %w", err)
	}
	var newest time.Time
	found := false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.Contains(name, "backup") && !strings.HasSuffix(name, ".json.gz") && !strings.HasSuffix(name, ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return time.Time{}, false, err
		}
		mt := info.ModTime()
		if !found || mt.After(newest) {
			newest = mt
			found = true
		}
	}
	if !found {
		return time.Time{}, false, nil
	}
	return newest, true, nil
}

func probeCAOK() (bool, string) {
	certs := strings.TrimSpace(os.Getenv("SWG_CERTS_DIR"))
	candidates := []string{}
	if certs != "" {
		candidates = append(candidates, filepath.Join(certs, "ca.crt"))
	}
	candidates = append(candidates,
		priv.PathInRoot("/certs/ca.crt"),
		"/certs/ca.crt",
	)
	var last string
	for _, p := range candidates {
		st, err := os.Stat(p)
		if err != nil {
			last = err.Error()
			continue
		}
		if st.IsDir() || st.Size() == 0 {
			last = "ca.crt empty or directory"
			continue
		}
		return true, ""
	}
	if last == "" {
		last = "CA path not configured"
	}
	return false, last
}

func probeLicenceOK() (bool, string) {
	// Fail closed without a readable active token (Redis entitlement is re-checked by sidecar).
	path := strings.TrimSpace(os.Getenv("SWG_LICENSE_ACTIVE_PATH"))
	if path == "" {
		path = "/data/license/active.token"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Sprintf("licence unreadable: %v", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return false, "licence token empty"
	}
	return true, "token_present"
}

func probeHAPeerOK() (bool, string) {
	layout := strings.ToLower(strings.TrimSpace(os.Getenv("SWG_LAYOUT")))
	if layout == "" {
		layout = strings.ToLower(strings.TrimSpace(readRuntimeEnvKey("SWG_LAYOUT")))
	}
	if layout == "" {
		return false, "SWG_LAYOUT unreadable"
	}
	if layout == "lite" || layout == "standard" {
		return true, "n/a"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	if !httpOK(client, envoyBReadyURL()) {
		return false, "envoy-b /ready not green"
	}
	return true, "envoy-b ready"
}

func readRuntimeEnvKey(key string) string {
	path := stackenv.RuntimeEnvPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

func freeBytesStatfs(mount string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(mount, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// cosignVerifyBlob checks an offline key-based signature with the cosign binary at bin.
//
// bin is an absolute path (production: BinCosign, the SHA-256 pinned cosign the image installs).
// The verifier is never looked up on PATH or relative to the working directory: amastan-priv runs as
// root with the caller's working directory, so a verify script found there would let whoever controls
// that directory decide the signature check (and run as root). A missing cosign refuses the bundle.
func cosignVerifyBlob(bin, keyPath, artifactPath, sigPath string) error {
	if !filepath.IsAbs(bin) {
		return fmt.Errorf("update: cosign path must be absolute (got %q); refusing", bin)
	}
	if st, err := os.Stat(bin); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("update: cosign missing at %s (the image installs the pinned cosign); refusing", bin)
	}
	cmd := exec.Command(bin, "verify-blob", "--key", keyPath, "--signature", sigPath, "--insecure-ignore-tlog=true", artifactPath) //nolint:gosec // fixed absolute path; arguments are paths, not shell
	cmd.Env = cosignEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("update: cosign verify failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// cosignEnv is the whole environment cosign gets: no inherited COSIGN_* / SIGSTORE_* / TUF_* settings.
func cosignEnv() []string {
	home := os.Getenv("HOME")
	if home == "" || !filepath.IsAbs(home) {
		home = "/"
	}
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=" + home}
}

func installedEdition() (string, error) {
	ed, ok := edition.Read()
	if !ok || ed == "" {
		return "", fmt.Errorf("update: edition file missing")
	}
	return string(ed), nil
}

func installedReleaseVersion() (string, error) {
	vars, err := stackenv.LoadReleaseEnv()
	if err != nil {
		return "", err
	}
	if v := strings.TrimSpace(vars["AMASTAN_RELEASE_VERSION"]); v != "" {
		return v, nil
	}
	// Fall back only when the tag itself is a release version shape.
	tag := strings.TrimSpace(vars["AMASTAN_PRODUCT_IMAGE_TAG"])
	if tag == "" {
		return "", fmt.Errorf("update: no AMASTAN_RELEASE_VERSION or AMASTAN_PRODUCT_IMAGE_TAG")
	}
	if _, err := parseReleaseVersion(tag); err == nil {
		return tag, nil
	}
	return "", fmt.Errorf("update: AMASTAN_RELEASE_VERSION missing (tag %q is not a release version)", tag)
}

// RequireInstalledVersion returns the installed release version or a refusal.
// Empty / unreadable installed versions must never skip the downgrade gate.
func RequireInstalledVersion(deps Deps) (string, error) {
	if deps.InstalledVersion == nil {
		return "", fmt.Errorf("update: installed version probe not configured")
	}
	v, err := deps.InstalledVersion()
	if err != nil {
		return "", fmt.Errorf("update: installed version unreadable: %w", err)
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("update: installed version empty; refuse apply/verify")
	}
	if _, err := parseReleaseVersion(v); err != nil {
		return "", fmt.Errorf("update: installed version unparseable %q: %w", v, err)
	}
	return v, nil
}

func dockerLoadTar(imageTar string) error {
	docker := "docker"
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_DOCKER_BIN"); ok && strings.TrimSpace(p) != "" {
		docker = strings.TrimSpace(p)
	}
	cmd := exec.Command(docker, "load", "-i", imageTar) //nolint:gosec
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker load: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
