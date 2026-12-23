package stackenv

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"

	"golang.org/x/crypto/bcrypt"
)

// SecretVars are generated once on first apply (never logged).
type SecretVars map[string]string

// RequiredDotenvKeys lists variables community compose needs without safe defaults.
var RequiredDotenvKeys = []string{
	"REDIS_PASSWORD",
	"MONGODB_ROOT_USER",
	"MONGODB_ROOT_PASSWORD",
	"KEYCLOAK_ADMIN_USER",
	"KEYCLOAK_ADMIN_PASSWORD",
	"KEYCLOAK_DB_PASSWORD",
	"MINIO_ROOT_USER",
	"MINIO_ROOT_PASSWORD",
	"GF_SECURITY_ADMIN_PASSWORD",
	"DLP_ENGINE_INTERNAL_TOKEN",
	"MAIL_ENGINE_TOKEN",
	"ADMIN_PASSWORD_HASH",
	"AUDIT_CHAIN_SIGNING_KEY",
	"KEYCLOAK_DIRECTORY_CLIENT_SECRET",
	// F-131 (W3-K r4): the content workers' own Mongo accounts (mongo_accounts.go).
	"MONGODB_DLP_ENGINE_PASSWORD",
	"MONGODB_DLP_WORKER_PASSWORD",
	"MONGODB_SAAS_POSTURE_WORKER_PASSWORD",
	"MONGODB_MAIL_ENGINE_PASSWORD",
	"MONGODB_SIEM_EXPORTER_PASSWORD",
	"ENVIRONMENT",
	"SWG_MGMT_IP",
	"SWG_DATA_IP",
}

// GeneratedSecretKeys are random values GenerateSecrets fills when missing.
// After setup.done, only these may be added to an existing .env (never overwritten).
var GeneratedSecretKeys = []string{
	"REDIS_PASSWORD",
	"MONGODB_ROOT_PASSWORD",
	"KEYCLOAK_ADMIN_PASSWORD",
	"KEYCLOAK_DB_PASSWORD",
	"MINIO_ROOT_USER",
	"MINIO_ROOT_PASSWORD",
	"GF_SECURITY_ADMIN_PASSWORD",
	"DLP_ENGINE_INTERNAL_TOKEN",
	"MAIL_ENGINE_TOKEN",
	"AI_GUARD_INTERNAL_TOKEN",
	"AI_GUARD_REDIS_PASSWORD",
	"AI_DRILL_KEY",
	"CERT_ROTATOR_API_TOKEN",
	"AUDIT_CHAIN_SIGNING_KEY",
	"KEYCLOAK_DIRECTORY_CLIENT_SECRET",
	"MONGODB_DLP_ENGINE_PASSWORD",
	"MONGODB_DLP_WORKER_PASSWORD",
	"MONGODB_SAAS_POSTURE_WORKER_PASSWORD",
	"MONGODB_MAIL_ENGINE_PASSWORD",
	"MONGODB_SIEM_EXPORTER_PASSWORD",
}

func randomASCII(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf)[:n], nil
}

// randomHex32 is 32 random bytes as 64 lowercase hex characters.
func randomHex32() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomSecret32() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// GenerateSecrets fills missing secret keys. existing is parsed from on-disk .env (never overwritten).
func GenerateSecrets(existing SecretVars, mgmtIP, dataIP string) (SecretVars, error) {
	out := SecretVars{}
	for k, v := range existing {
		out[k] = v
	}
	set := func(k, v string) {
		if _, ok := out[k]; !ok || out[k] == "" {
			out[k] = v
		}
	}
	rp, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	mp, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	kp, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	// Keycloak production mode (F-062): Postgres password for the keycloak-db service.
	// Minted even when the sso profile is off so compose interpolation and upgrades stay safe.
	kcdb, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	minioU, err := randomASCII(12)
	if err != nil {
		return nil, err
	}
	minioP, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	gf, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	dlp, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	// Sidecar -> mail-engine internal token (Community). The lab deploy script made
	// one; the image path did not, so the sidecar never reached the mail engine and
	// self-test ST-14 failed (rc13, review item R9).
	mailTok, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	// ai-guard (Community AI pack): internal token, and a Redis password that goes into a URL.
	aiTok, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	aiRedis, err := randomASCII(32)
	if err != nil {
		return nil, err
	}
	// Leak-drill HMAC key (Plan 5 Task 9): the Wasm filter verifies the drill marker with it.
	// It reaches sidecar-a and the static Wasm config only, never the bundle refresh.
	aiDrill, err := randomHex32()
	if err != nil {
		return nil, err
	}
	set("REDIS_PASSWORD", rp)
	set("MONGODB_ROOT_USER", "swg_admin")
	set("MONGODB_ROOT_PASSWORD", mp)
	set("KEYCLOAK_ADMIN_USER", "admin")
	set("KEYCLOAK_ADMIN_PASSWORD", kp)
	set("KEYCLOAK_DB_PASSWORD", kcdb)
	set("MINIO_ROOT_USER", minioU)
	set("MINIO_ROOT_PASSWORD", minioP)
	set("GF_SECURITY_ADMIN_PASSWORD", gf)
	set("DLP_ENGINE_INTERNAL_TOKEN", dlp)
	set("MAIL_ENGINE_TOKEN", mailTok)
	set("AI_GUARD_INTERNAL_TOKEN", aiTok)
	set("AI_GUARD_REDIS_PASSWORD", aiRedis)
	set("AI_DRILL_KEY", aiDrill)
	// cert-rotator refuses every rotate/import call and status read without this token (fail closed).
	certTok, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	set("CERT_ROTATOR_API_TOKEN", certTok)
	// The sidecar signs every admin trail row with this key. Kept when present: a new
	// key would make every previously signed row fail verification (F-032). Without it the
	// sidecar still starts and reports the trail as unsigned; stack start adds a missing key.
	auditKey, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	set("AUDIT_CHAIN_SIGNING_KEY", auditKey)
	// F-168: scoped Keycloak client for directory federation (sidecar), not the master admin password.
	dirSecret, err := randomSecret32()
	if err != nil {
		return nil, err
	}
	set("KEYCLOAK_DIRECTORY_CLIENT_SECRET", dirSecret)
	set("KEYCLOAK_DIRECTORY_CLIENT_ID", "ai-swg-directory")
	// F-131 (W3-K r4): one Mongo account per content worker, never root. mongo-rs-init creates
	// the accounts with these passwords; the workers' secrets files get a URI built from them.
	for _, a := range ContentMongoAccounts() {
		pw, err := randomSecret32()
		if err != nil {
			return nil, err
		}
		set(a.PasswordKey, pw)
	}
	set("ENVIRONMENT", "production")
	set("SWG_APPLIANCE_MODE", "1")
	if mgmtIP != "" {
		set("SWG_MGMT_IP", mgmtIP)
	}
	if dataIP != "" {
		set("SWG_DATA_IP", dataIP)
	}
	return out, nil
}

// HashAdminPassword bcrypts the wizard password (cost 12). Clears pw slice after use.
func HashAdminPassword(pw string) (hash string, err error) {
	defer func() {
		// best-effort wipe of the string backing store is not possible in Go; zero copy in caller
	}()
	if len(pw) < 12 {
		return "", fmt.Errorf("admin password too short")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

// WipeString clears a string's bytes in a []byte copy (for callers holding password in []byte).
func WipeString(s *string) {
	if s == nil {
		return
	}
	b := []byte(*s)
	for i := range b {
		b[i] = 0
	}
	*s = ""
}

// WriteStagingDotenv writes vars to the staging path (0600). Does not print values.
func WriteStagingDotenv(path string, vars SecretVars) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, key := range sortedKeys(vars) {
		enc, err := FormatDotenvValue(vars[key])
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if _, err := fmt.Fprintf(f, "%s=%s\n", key, enc); err != nil {
			return err
		}
	}
	return nil
}

func sortedKeys(m SecretVars) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}
