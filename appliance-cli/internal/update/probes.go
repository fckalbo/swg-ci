package update

// SharedPreCheck probes as they run on a built appliance: amastan-priv, root, on the HOST, with a
// scrubbed environment (internal/priv/execenv.go). They read host paths and host-loopback ports only,
// never a container path, and never take a path, URL or layout from a plain environment variable
// (an operator could set one): the only seams are test-gated (diskencrypt.ResolveTestEnv).
//
// Where each fact lives (compose: docker-compose.yml, compose/community/appliance-services.yml,
// compose/layout/standard.yml; image: packaging/image/scripts/01-install-amastan-host.sh):
//   - backups: the named volume <project>_backup_data (sidecar BACKUP_DIRECTORY=/var/lib/swg-backups),
//     project = the -p of SWG_COMPOSE_CMD in runtime.env, data folder from `docker volume inspect`;
//   - appliance CA: <install root>/certs/ca.crt (cert-rotator ./certs:/certs, CA_CERT=/certs/ca.crt);
//   - licence: Lite ships none; Community ships SWG_LICENSE_KEY_FILE (/etc/amastan/swg-license.key),
//     checked against <install root>/config/license/keyring/<kid>.pub as the sidecar does;
//   - edge: sidecar-a 127.0.0.1:8010 (container :8000) and Envoy read-only admin 127.0.0.1:9901,
//     both published on host loopback only; the data-role :8010 listener is not used here;
//   - HA peer: envoy-b 127.0.0.1:9902 on the ha layout only (ha-only profile on lite/standard).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	// BinDocker is the Docker CLI on the Ubuntu 24.04 appliance. Never looked up on PATH.
	BinDocker = "/usr/bin/docker"

	sidecarHealthURL = "http://127.0.0.1:8010/health"
	envoyAReadyFixed = "http://127.0.0.1:9901/ready"
	envoyBReadyFixed = "http://127.0.0.1:9902/ready"

	backupVolumeKey     = "backup_data"
	dockerProbeTimeout  = 20 * time.Second
	maxRuntimeEnvBytes  = 1 << 20
	maxReleaseEnvBytes  = 1 << 20
	maxCABytes          = 1 << 20
	maxLicenceBytes     = 64 << 10
	maxLicencePubBytes  = 16 << 10
	licenceTokenPrefix  = "SWG-LIC-v2"
	licenceKeyFilePlace = "/etc/amastan/"
)

var (
	composeProjectRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	// Same pattern the sidecar accepts for created and uploaded backups (backup_api._safe_backup_basename).
	backupNameRE = regexp.MustCompile(`^swg-backup-[a-zA-Z0-9._-]+\.json\.gz$`)
	// Same rule as sidecar licensing/verify.py _KID_RE: a plain key id, never a path.
	licenceKidRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// Lab self-mint key ids; never accepted on an appliance (sidecar LAB_KIDS).
	labLicenceKids = map[string]bool{"": true, "lab": true, "test": true}
)

// dockerBin is BinDocker (test seam: AMASTAN_DOCKER_BIN, disposable marker only).
func dockerBin() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_DOCKER_BIN"); ok && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	return BinDocker
}

// runtimeEnvPath is /etc/amastan/runtime.env under the live root (test: AMASTAN_RUNTIME_ENV_FORCE).
func runtimeEnvPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_RUNTIME_ENV_FORCE"); ok && strings.TrimSpace(p) != "" {
		return p
	}
	return priv.RuntimeEnvPath()
}

// loadRuntimeEnv reads runtime.env (values written with printf %q). Missing or unreadable is an error.
func loadRuntimeEnv() (map[string]string, error) {
	path := runtimeEnvPath()
	raw, err := readUntrustedFile(path, maxRuntimeEnvBytes)
	if err != nil {
		return nil, fmt.Errorf("runtime.env %s: %w", path, err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = selftest.UnquoteBash(strings.TrimSpace(v))
	}
	return out, nil
}

// readUntrustedFile reads a regular file without following a symlink at the last component.
func readUntrustedFile(path string, max int64) ([]byte, error) {
	f, err := openUntrustedFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return raw, nil
}

// --- edge ready ---

func localhostEdgeReady() (bool, error) {
	// Operator edge_ready fact: sidecar-a /health and Envoy /ready, both on host loopback only.
	client := probeHTTPClient()
	if !httpOK(client, sidecarHealthURL) || !httpOK(client, envoyAReadyURL()) {
		return false, nil
	}
	return true, nil
}

func envoyAReadyURL() string { return envoyAReadyFixed }

func envoyBReadyURL() string { return envoyBReadyFixed }

func probeHTTPClient() *http.Client { return &http.Client{Timeout: 2 * time.Second} }

// httpOK is true only for a direct 200: no redirect is followed and no proxy is used.
func httpOK(client *http.Client, url string) bool {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Transport = &http.Transport{Proxy: nil, DisableKeepAlives: true}
	resp, err := c.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode == http.StatusOK
}

// --- backup ---

// composeProject is the -p of SWG_COMPOSE_CMD in runtime.env (amastan-community on built images,
// swg-project on the lab). Missing or malformed refuses: no guessed project.
func composeProject() (string, error) {
	env, err := loadRuntimeEnv()
	if err != nil {
		return "", err
	}
	cmd := strings.TrimSpace(env["SWG_COMPOSE_CMD"])
	if cmd == "" {
		return "", fmt.Errorf("SWG_COMPOSE_CMD missing from %s", runtimeEnvPath())
	}
	p := stackenv.ComposeProjectName(cmd)
	if !composeProjectRE.MatchString(p) {
		return "", fmt.Errorf("SWG_COMPOSE_CMD has no valid compose project (-p %q)", p)
	}
	return p, nil
}

// backupVolumeDir is the data folder of <project>_backup_data from `docker volume inspect`.
func backupVolumeDir() (string, error) {
	project, err := composeProject()
	if err != nil {
		return "", err
	}
	vol := project + "_" + backupVolumeKey
	ctx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, dockerBin(), "volume", "inspect", "--format", "{{.Mountpoint}}", vol) //nolint:gosec // fixed absolute path; vol is validated
	cmd.Env = priv.CleanExecEnv()
	cmd.Dir = "/"
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker volume inspect %s: %v: %s", vol, err, strings.TrimSpace(stderr.String()))
	}
	mp := strings.TrimSpace(string(out))
	if mp == "" || strings.ContainsAny(mp, "\r\n") || !filepath.IsAbs(mp) || filepath.Clean(mp) != mp {
		return "", fmt.Errorf("docker volume inspect %s: unusable mountpoint %q", vol, mp)
	}
	st, err := os.Lstat(mp)
	if err != nil {
		return "", fmt.Errorf("backup volume %s: %w", vol, err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("backup volume %s: %s is not a directory", vol, mp)
	}
	return mp, nil
}

func probeLatestBackupAt() (time.Time, bool, error) {
	dir, err := backupVolumeDir()
	if err != nil {
		return time.Time{}, false, fmt.Errorf("backup volume unreadable: %w", err)
	}
	return latestBackupIn(dir)
}

// latestBackupIn returns the newest swg-backup-*.json.gz regular file (symlinks never count).
func latestBackupIn(dir string) (time.Time, bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("backup directory unreadable: %w", err)
	}
	var newest time.Time
	found := false
	for _, e := range entries {
		if !e.Type().IsRegular() || !backupNameRE.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return time.Time{}, false, err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if mt := info.ModTime(); !found || mt.After(newest) {
			newest = mt
			found = true
		}
	}
	return newest, found, nil
}

// --- CA ---

// applianceCAPath is the CA cert-rotator manages: ./certs/ca.crt under the install root.
func applianceCAPath() string {
	return filepath.Join(stackenv.InstallRoot(), "certs", "ca.crt")
}

func probeCAOK() (bool, string) {
	return checkCACert(applianceCAPath(), time.Now())
}

// checkCACert accepts only a currently valid CA certificate (PEM) at path.
func checkCACert(path string, now time.Time) (bool, string) {
	raw, err := readUntrustedFile(path, maxCABytes)
	if err != nil {
		return false, fmt.Sprintf("appliance CA %s unreadable: %v", path, err)
	}
	var block *pem.Block
	rest := raw
	for {
		block, rest = pem.Decode(rest)
		if block == nil || block.Type == "CERTIFICATE" {
			break
		}
	}
	if block == nil {
		return false, fmt.Sprintf("appliance CA %s holds no PEM certificate", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, fmt.Sprintf("appliance CA %s unparseable: %v", path, err)
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return false, fmt.Sprintf("appliance CA %s is not a CA certificate", path)
	}
	if now.Before(cert.NotBefore) {
		return false, fmt.Sprintf("appliance CA %s not valid before %s", path, cert.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(cert.NotAfter) {
		return false, fmt.Sprintf("appliance CA %s expired %s", path, cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return true, "valid until " + cert.NotAfter.UTC().Format(time.RFC3339)
}

// --- licence ---

func probeLicenceOK() (bool, string) {
	ed, ok := edition.Read()
	if !ok {
		return false, fmt.Sprintf("edition unreadable (%s)", edition.FilePath())
	}
	switch ed {
	case edition.Lite:
		// Lite ships no licence (01-install-amastan-host.sh removes any token): nothing to check.
		return true, "n/a (Lite ships no licence)"
	case edition.Community:
		path, err := licenceTokenPath()
		if err != nil {
			return false, err.Error()
		}
		keyring := filepath.Join(stackenv.InstallRoot(), "config", "license", "keyring")
		return verifyLicenceToken(path, keyring, time.Now())
	}
	return false, fmt.Sprintf("unknown edition %q", ed)
}

// licenceTokenPath is SWG_LICENSE_KEY_FILE from runtime.env: the file amastan-stack-up exports to the
// sidecar as SWG_LICENSE_KEY. It must sit under /etc/amastan/ (same rule as priv runtime-set).
func licenceTokenPath() (string, error) {
	env, err := loadRuntimeEnv()
	if err != nil {
		return "", err
	}
	p := strings.TrimSpace(env["SWG_LICENSE_KEY_FILE"])
	if p == "" {
		return "", fmt.Errorf("SWG_LICENSE_KEY_FILE missing from %s", runtimeEnvPath())
	}
	if filepath.Clean(p) != p || !strings.HasPrefix(p, licenceKeyFilePlace) {
		return "", fmt.Errorf("SWG_LICENSE_KEY_FILE %q is not a clean path under %s", p, licenceKeyFilePlace)
	}
	return priv.PathInRoot(p), nil
}

func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// verifyLicenceToken checks the token the way the sidecar does (sidecar/app/licensing/verify.py):
// SWG-LIC-v2.<header>.<payload>.<sig>, Ed25519 over the payload bytes, key <keyring>/<kid>.pub,
// no lab kid. Expiry is reported, not refused: an expired licence runs with Community limits.
func verifyLicenceToken(path, keyringDir string, now time.Time) (bool, string) {
	raw, err := readUntrustedFile(path, maxLicenceBytes)
	if err != nil {
		return false, fmt.Sprintf("licence %s unreadable: %v", path, err)
	}
	// amastan-stack-up strips CR/LF before exporting the token.
	tok := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(string(raw)))
	if tok == "" {
		return false, "licence token empty"
	}
	if !strings.HasPrefix(tok, licenceTokenPrefix+".") {
		return false, "licence is not an " + licenceTokenPrefix + " token"
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 4 {
		return false, "licence token must have header, payload and signature"
	}
	hdrRaw, err := decodeB64URL(parts[1])
	if err != nil {
		return false, "licence header undecodable"
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return false, "licence header unparseable"
	}
	if hdr.Alg != "Ed25519" && hdr.Alg != "EdDSA" {
		return false, fmt.Sprintf("licence alg %q unsupported", hdr.Alg)
	}
	kid := strings.TrimSpace(hdr.Kid)
	if labLicenceKids[kid] {
		return false, "lab licence keys are not accepted on an appliance"
	}
	if !licenceKidRE.MatchString(kid) || strings.Contains(kid, "..") {
		return false, "licence key id is not a plain key name"
	}
	pubPath := filepath.Join(keyringDir, kid+".pub")
	pubRaw, err := readUntrustedFile(pubPath, maxLicencePubBytes)
	if err != nil {
		return false, fmt.Sprintf("licence key %s unreadable: %v", kid, err)
	}
	block, _ := pem.Decode(pubRaw)
	if block == nil {
		return false, fmt.Sprintf("licence key %s is not PEM", kid)
	}
	pk, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false, fmt.Sprintf("licence key %s unparseable", kid)
	}
	pub, ok := pk.(ed25519.PublicKey)
	if !ok {
		return false, fmt.Sprintf("licence key %s is not Ed25519", kid)
	}
	body, err := decodeB64URL(parts[2])
	if err != nil {
		return false, "licence payload undecodable"
	}
	sig, err := decodeB64URL(parts[3])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false, "licence signature malformed"
	}
	if !ed25519.Verify(pub, body, sig) {
		return false, "licence signature verification failed"
	}
	var claims struct {
		LicID     string `json:"lic_id"`
		ExpiresAt *int64 `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &claims); err != nil || strings.TrimSpace(claims.LicID) == "" || claims.ExpiresAt == nil {
		return false, "licence claims incomplete (lic_id, expires_at)"
	}
	exp := time.Unix(*claims.ExpiresAt, 0).UTC()
	detail := fmt.Sprintf("verified kid=%s lic_id=%s expires=%s", kid, claims.LicID, exp.Format("2006-01-02"))
	if now.After(exp) {
		detail += " (expired: Community limits apply)"
	}
	return true, detail
}

// --- HA peer ---

// probeHAPeerOK reads SWG_LAYOUT from runtime.env only. lite/standard run one Envoy (envoy-b is in
// the ha-only profile there): n/a. ha needs envoy-b /ready on 127.0.0.1:9902. Anything else refuses.
func probeHAPeerOK() (bool, string) {
	env, err := loadRuntimeEnv()
	if err != nil {
		return false, "SWG_LAYOUT unreadable: " + err.Error()
	}
	layout := strings.ToLower(strings.TrimSpace(env["SWG_LAYOUT"]))
	switch layout {
	case "":
		return false, "SWG_LAYOUT missing from " + runtimeEnvPath()
	case "lite", "standard":
		return true, "n/a"
	case "ha":
		if !httpOK(probeHTTPClient(), envoyBReadyURL()) {
			return false, "envoy-b /ready not green"
		}
		return true, "envoy-b ready"
	}
	return false, fmt.Sprintf("unknown SWG_LAYOUT %q", layout)
}
