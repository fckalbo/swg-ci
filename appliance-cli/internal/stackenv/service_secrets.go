package stackenv

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Per-service secrets files (W2-K2). The most sensitive stack secrets are not handed to every
// container through the shared .env: each consumer gets its own file under
// <install root>/secrets, which compose reads with a required `env_file:` entry. A missing file
// is a hard compose error, so the files must exist before anything renders a compose file.
//
// This is the Go twin of prep_write_service_secrets in
// scripts/appliance/stack-prepare/lib-stack-prepare.sh (which still runs at every stack start).
// Same files, keys, key order, modes, owners and line format: service_secrets_drift_test.go
// fails when the two differ.

// ServiceSecretsDirName is the directory under the install root that holds the files.
const ServiceSecretsDirName = "secrets"

const (
	serviceSecretsDirMode  os.FileMode = 0o700
	serviceSecretsFileMode os.FileMode = 0o600
)

// serviceSecretsFailAfterStaging, when > 0, makes WriteServiceSecrets return an error after
// staging that many files (tests only, F-139). Zero means off. Only _test files set it.
var serviceSecretsFailAfterStaging int

// copyServiceSecretsEntryAfterLstat, when set, runs after Lstat on a kept regular file and
// before it is opened (tests only): a test replaces the path with a symlink to prove the
// open refuses to follow it. Only _test files set it.
var copyServiceSecretsEntryAfterLstat func(src string)

// ServiceSecretFile is one per-service env file.
type ServiceSecretFile struct {
	// Name is the file name under secrets/.
	Name string
	// Keys are copied from the stack .env, in this order. A key that is absent or blank is skipped.
	Keys []string
	// OwnerUID is the host owner (uid and gid) set when the writer runs as root: the uid of the
	// container process that consumes the file, 0 for root.
	OwnerUID int
	// Derived lines follow the copied keys, in this order: names the consumer image reads that
	// the stack .env does not carry (see ServiceSecretDerived).
	Derived []ServiceSecretDerived
	// MongoAccount, when set, adds MONGODB_URI built for this account only (MongoURI of its
	// user and the .env value of its password key), after the derived lines. No password, no
	// line: the stack .env's own MONGODB_URI (root, for the sidecars) is never copied here.
	MongoAccount *MongoAccount
	// DefaultWhenAbsent lines are appended when the key is not in the stack .env at all
	// (a key that is present but blank gets no line, as in the bash writer).
	DefaultWhenAbsent []ServiceSecretDefault
}

// ServiceSecretDerived is a line for a name the consumer image expects and the stack .env
// does not carry: an alias (the value of another .env key under this name: KC_DB_PASSWORD and
// POSTGRES_PASSWORD are KEYCLOAK_DB_PASSWORD) or a fixed value (the bootstrap admin name).
//
// The line is written only when the .env did not set Key itself (then Key is copied like any
// other key of the file, and wins) and at least one of the When keys is set. Its value is the
// trimmed value of From, or Fallback when From is empty or blank; no value, no line.
type ServiceSecretDerived struct {
	Key      string
	From     string   // .env key whose value is written under Key; "" for a fixed value
	Fallback string   // the value when From is "" or blank in the .env
	When     []string // .env keys; one of them must be set (not blank)
}

// ServiceSecretDefault is a fixed line for a key the stack .env does not carry.
type ServiceSecretDefault struct {
	Key   string
	Value string
}

// ServiceSecretFiles is the mapping of stack .env keys to per-service files.
//
// The rotator token is in cert-rotator.env only. The rotator and the control sidecars
// (sidecar, sidecar-a, sidecar-b) list that file in their env_file. sidecar.env, which every
// sidecar lists (sidecar-c and sidecar-d too), does not carry it.
var ServiceSecretFiles = []ServiceSecretFile{
	{
		Name:     "cert-rotator.env",
		Keys:     []string{"CERT_ROTATOR_API_TOKEN"},
		OwnerUID: 10004, // rotator USER
	},
	{
		Name: "sidecar.env",
		Keys: []string{
			"AUDIT_CHAIN_SIGNING_KEY",
			"AI_DRILL_KEY",
			"JWT_PRIVATE_KEY_PATH",
			"MONGODB_ROOT_PASSWORD",
			// F-168: scoped directory federation client (not the master admin password).
			"KEYCLOAK_DIRECTORY_CLIENT_ID",
			"KEYCLOAK_DIRECTORY_CLIENT_SECRET",
		},
		OwnerUID: 10005, // sidecar family USER
		DefaultWhenAbsent: []ServiceSecretDefault{
			{Key: "JWT_PRIVATE_KEY_PATH", Value: "/config/jwt/private.pem"},
			{Key: "KEYCLOAK_DIRECTORY_CLIENT_ID", Value: "ai-swg-directory"},
		},
	},
	// mongo-rs-init (and the single-node mongodb service) read this file. The content workers'
	// account passwords are here so mongo-rs-init can create the accounts (F-131, W3-K r4).
	{
		Name: "mongodb.env",
		Keys: []string{
			"MONGODB_ROOT_PASSWORD",
			"MONGODB_ROOT_USER",
			"MONGODB_DLP_ENGINE_PASSWORD",
			"MONGODB_DLP_WORKER_PASSWORD",
			"MONGODB_SAAS_POSTURE_WORKER_PASSWORD",
			"MONGODB_MAIL_ENGINE_PASSWORD",
			"MONGODB_SIEM_EXPORTER_PASSWORD",
		},
		OwnerUID: 0, // the mongo image entrypoint runs as root
	},
	// Keycloak production DB (F-062, W2-L): the database password and the bootstrap admin
	// password only in the two consumer files, under the names each image reads.
	// The bootstrap admin name is KEYCLOAK_ADMIN_USER (default admin), the name the control
	// sidecars log in with. The database user and database name are not settings: compose
	// fixes both ("keycloak"), so no key carries them.
	{
		Name: "keycloak.env",
		Keys: []string{
			"KEYCLOAK_ADMIN_USER",
			"KEYCLOAK_ADMIN_PASSWORD",
			"KEYCLOAK_DB_PASSWORD",
			"KC_DB_PASSWORD",
			"KC_BOOTSTRAP_ADMIN_PASSWORD",
			"KEYCLOAK_ADMIN",
			// keycloak-init creates the directory client with this secret (F-168).
			"KEYCLOAK_DIRECTORY_CLIENT_ID",
			"KEYCLOAK_DIRECTORY_CLIENT_SECRET",
		},
		OwnerUID: 1000, // the keycloak image USER
		Derived: []ServiceSecretDerived{
			{Key: "KC_DB_PASSWORD", From: "KEYCLOAK_DB_PASSWORD", When: []string{"KEYCLOAK_DB_PASSWORD"}},
			{Key: "KC_BOOTSTRAP_ADMIN_PASSWORD", From: "KEYCLOAK_ADMIN_PASSWORD", When: []string{"KEYCLOAK_ADMIN_PASSWORD"}},
			{Key: "KEYCLOAK_ADMIN", From: "KEYCLOAK_ADMIN_USER", Fallback: "admin", When: []string{"KEYCLOAK_ADMIN_PASSWORD"}},
			{Key: "KC_BOOTSTRAP_ADMIN_USERNAME", From: "KEYCLOAK_ADMIN_USER", Fallback: "admin", When: []string{"KEYCLOAK_ADMIN_PASSWORD"}},
		},
		DefaultWhenAbsent: []ServiceSecretDefault{
			{Key: "KEYCLOAK_DIRECTORY_CLIENT_ID", Value: "ai-swg-directory"},
		},
	},
	{
		Name: "keycloak-db.env",
		Keys: []string{
			"POSTGRES_PASSWORD",
			"KEYCLOAK_DB_PASSWORD",
		},
		OwnerUID: 0, // the postgres entrypoint starts as root, then drops to uid 999
		Derived: []ServiceSecretDerived{
			{Key: "POSTGRES_PASSWORD", From: "KEYCLOAK_DB_PASSWORD", When: []string{"KEYCLOAK_DB_PASSWORD"}},
		},
	},
	// F-131: content workers get only what they read — never the five sensitive keys
	// (rotator token, trail key, AI drill key, Keycloak admin password, Mongo root password).
	// W3-K r4: nor a root sign-in. Each signs in to Mongo with its own account (MongoAccount).
	{
		Name: "dlp-engine.env",
		Keys: []string{
			"REDIS_PASSWORD",
			"DLP_ENGINE_INTERNAL_TOKEN",
		},
		OwnerUID:     10005,
		MongoAccount: &MongoAccount{User: "swg_dlp_engine", PasswordKey: "MONGODB_DLP_ENGINE_PASSWORD"},
	},
	{
		Name: "dlp-worker.env",
		Keys: []string{
			"REDIS_PASSWORD",
		},
		OwnerUID:     10005,
		MongoAccount: &MongoAccount{User: "swg_dlp_worker", PasswordKey: "MONGODB_DLP_WORKER_PASSWORD"},
	},
	{
		Name: "saas-posture-worker.env",
		Keys: []string{
			"REDIS_PASSWORD",
		},
		OwnerUID:     10005,
		MongoAccount: &MongoAccount{User: "swg_saas_posture_worker", PasswordKey: "MONGODB_SAAS_POSTURE_WORKER_PASSWORD"},
	},
	{
		Name: "mail-engine.env",
		Keys: []string{
			"MAIL_ENGINE_TOKEN",
		},
		OwnerUID:     10005,
		MongoAccount: &MongoAccount{User: "swg_mail_engine", PasswordKey: "MONGODB_MAIL_ENGINE_PASSWORD"},
	},
	// W9-1e: the SIEM exporter (export-only process, no listener): Redis and its own Mongo
	// account (read and watch the exported collections, write the dead letters) only.
	{
		Name: "siem-exporter.env",
		Keys: []string{
			"REDIS_PASSWORD",
		},
		OwnerUID:     10005,
		MongoAccount: &MongoAccount{User: "swg_siem_exporter", PasswordKey: "MONGODB_SIEM_EXPORTER_PASSWORD"},
	},
}

// ServiceSecretsDir is <installRoot>/secrets.
func ServiceSecretsDir(installRoot string) string {
	return filepath.Join(installRoot, ServiceSecretsDirName)
}

// WriteServiceSecretsFromDotenv writes the per-service files from the stack .env at dotenvPath.
// A missing or empty .env is an error (as in the bash writer): writing from nothing would
// replace the files of a running appliance with empty ones.
func WriteServiceSecretsFromDotenv(installRoot, dotenvPath string) error {
	st, err := os.Stat(dotenvPath)
	if err != nil {
		return fmt.Errorf("service secrets: stack .env: %w", err)
	}
	if st.Size() == 0 {
		return fmt.Errorf("service secrets: stack .env %s is empty", dotenvPath)
	}
	vars, err := ParseDotenv(dotenvPath)
	if err != nil {
		return fmt.Errorf("service secrets: stack .env: %w", err)
	}
	return WriteServiceSecrets(installRoot, vars)
}

// WriteServiceSecrets writes <installRoot>/secrets/<service>.env (mode 0600) from vars.
// F-139: every file is staged under secrets.next and the directory is swapped in one rename
// step, so a failure leaves all old files or all new files. As root each file is given to its
// consumer's uid; any other user leaves the owner alone. Values are never printed, and never
// appear in an error.
func WriteServiceSecrets(installRoot string, vars SecretVars) error {
	if strings.TrimSpace(installRoot) == "" {
		return fmt.Errorf("service secrets: no install root")
	}
	bodies := make([][]byte, len(ServiceSecretFiles))
	for i, f := range ServiceSecretFiles {
		body, err := serviceSecretBody(f, vars)
		if err != nil {
			return err
		}
		bodies[i] = body
	}
	dir := ServiceSecretsDir(installRoot)
	if err := refuseServiceSecretsSymlink(dir); err != nil {
		return err
	}
	next := dir + ".next"
	prev := dir + ".prev"
	_ = os.RemoveAll(next)
	_ = os.RemoveAll(prev)
	if err := os.MkdirAll(next, serviceSecretsDirMode); err != nil {
		return fmt.Errorf("service secrets: %w", err)
	}
	if err := os.Chmod(next, serviceSecretsDirMode); err != nil {
		_ = os.RemoveAll(next)
		return fmt.Errorf("service secrets: %w", err)
	}
	euid := os.Geteuid()
	for i, f := range ServiceSecretFiles {
		if serviceSecretsFailAfterStaging > 0 && i >= serviceSecretsFailAfterStaging {
			_ = os.RemoveAll(next)
			return fmt.Errorf("service secrets: injected staging failure after %d files", i)
		}
		if err := writeServiceSecretFile(next, f, bodies[i], euid); err != nil {
			_ = os.RemoveAll(next)
			return err
		}
	}
	// Directory swap: live -> prev, next -> live, drop prev. A crash between the two renames
	// leaves secrets.prev (old) and may leave secrets missing; stack-prepare rewrites on start.
	if st, err := os.Lstat(dir); err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			_ = os.RemoveAll(next)
			return fmt.Errorf("service secrets: %s is a symbolic link; refusing to write through it", dir)
		}
		if err := os.Rename(dir, prev); err != nil {
			_ = os.RemoveAll(next)
			return fmt.Errorf("service secrets: %w", err)
		}
	} else if !os.IsNotExist(err) {
		_ = os.RemoveAll(next)
		return fmt.Errorf("service secrets: %w", err)
	}
	// Keep unmanaged files (README, operator notes) from the previous secrets/ directory.
	if st, err := os.Lstat(prev); err == nil && st.IsDir() {
		managed := map[string]bool{}
		for _, f := range ServiceSecretFiles {
			managed[f.Name] = true
		}
		entries, _ := os.ReadDir(prev)
		for _, e := range entries {
			if managed[e.Name()] {
				continue
			}
			src := filepath.Join(prev, e.Name())
			dst := filepath.Join(next, e.Name())
			if err := copyServiceSecretsEntry(src, dst); err != nil {
				_ = os.RemoveAll(next)
				_ = os.Rename(prev, dir) // restore
				return fmt.Errorf("service secrets: preserve %s: %w", e.Name(), err)
			}
		}
	}
	if err := os.Rename(next, dir); err != nil {
		_ = os.Rename(prev, dir) // best-effort restore
		_ = os.RemoveAll(next)
		return fmt.Errorf("service secrets: %w", err)
	}
	_ = os.RemoveAll(prev)
	return nil
}

// copyServiceSecretsEntry copies a file or directory from an old secrets/ into the staged next/.
func copyServiceSecretsEntry(src, dst string) error {
	st, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	}
	if st.IsDir() {
		if err := os.MkdirAll(dst, st.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyServiceSecretsEntry(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if copyServiceSecretsEntryAfterLstat != nil {
		copyServiceSecretsEntryAfterLstat(src)
	}
	// Match the bash twin (lib-stack-prepare.sh copy_kept): open the source with
	// O_NOFOLLOW so a symlink planted after Lstat is refused (ELOOP), not followed.
	fd, err := unix.Open(src, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(fd), src)
	defer in.Close()
	outFd, err := unix.Open(dst, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, uint32(st.Mode().Perm()))
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(outFd), dst)
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// refuseServiceSecretsSymlink fails when secrets/ exists as a symbolic link (F-140 twin).
func refuseServiceSecretsSymlink(dir string) error {
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("service secrets: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("service secrets: %s is a symbolic link; refusing to write through it", dir)
	}
	if !st.IsDir() {
		return fmt.Errorf("service secrets: %s is not a directory", dir)
	}
	return nil
}

// serviceSecretBody renders one file: one line per key in table order, the value as parsed
// from the stack .env, then the derived lines, the account's MONGODB_URI, and the defaults
// for keys the .env does not carry.
func serviceSecretBody(f ServiceSecretFile, vars SecretVars) ([]byte, error) {
	var b bytes.Buffer
	written := map[string]bool{}
	for _, k := range f.Keys {
		v, ok := vars[k]
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		line, err := serviceSecretLine(f.Name, k, v)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
		written[k] = true
	}
	for _, d := range f.Derived {
		if written[d.Key] {
			continue
		}
		wanted := false
		for _, w := range d.When {
			if strings.TrimSpace(vars[w]) != "" {
				wanted = true
			}
		}
		if !wanted {
			continue
		}
		value := ""
		if d.From != "" {
			value = strings.TrimSpace(vars[d.From])
		}
		if value == "" {
			value = d.Fallback
		}
		if value == "" {
			continue
		}
		line, err := serviceSecretLine(f.Name, d.Key, value)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	if a := f.MongoAccount; a != nil && strings.TrimSpace(vars[a.PasswordKey]) != "" {
		line, err := serviceSecretLine(f.Name, "MONGODB_URI", MongoURI(a.User, vars[a.PasswordKey]))
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	for _, d := range f.DefaultWhenAbsent {
		if _, ok := vars[d.Key]; ok {
			continue
		}
		line, err := serviceSecretLine(f.Name, d.Key, d.Value)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
	}
	return b.Bytes(), nil
}

// serviceSecretLine is "KEY=value\n" as compose must read it back. Compose applies its own
// env-file rules to these files: in a bare value "$" is interpolated and " #" starts a comment.
// A value is written bare only when every character is one compose never interprets
// (serviceSecretBareValue); any other value is single-quoted, which compose keeps literally.
// A value that cannot be single-quoted (it holds a single quote or a line break) is refused;
// the error names the key, never the value.
func serviceSecretLine(file, key, value string) (string, error) {
	if strings.ContainsAny(value, "'\r\n\x00") {
		return "", fmt.Errorf("service secrets: %s: the value of %s contains a single quote or a line break; it cannot be written to an env file", file, key)
	}
	if serviceSecretBareValue(value) {
		return key + "=" + value + "\n", nil
	}
	return key + "='" + value + "'\n", nil
}

// serviceSecretBareValue reports whether value matches [A-Za-z0-9_./:@%+=,-]* (the same
// pattern as the bash writer). Everything Setup generates does: base64, hex, the JWT key path.
func serviceSecretBareValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case strings.IndexByte("_./:@%+=,-", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// ensureServiceSecretsDir creates the directory (0700) when it is missing. An existing
// directory keeps its mode. A symbolic link is refused: the files would be written wherever
// it points.
func ensureServiceSecretsDir(dir string) error {
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(dir, serviceSecretsDirMode); err != nil {
			return fmt.Errorf("service secrets: %w", err)
		}
		// MkdirAll is subject to the umask; the mode is part of the contract.
		if err := os.Chmod(dir, serviceSecretsDirMode); err != nil {
			return fmt.Errorf("service secrets: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("service secrets: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("service secrets: %s is a symbolic link; refusing to write through it", dir)
	}
	if !st.IsDir() {
		return fmt.Errorf("service secrets: %s is not a directory", dir)
	}
	return nil
}

// serviceSecretOwner says whether the writer sets the owner, and to which uid. Only root can
// give a file away; any other user leaves the owner alone.
func serviceSecretOwner(euid int, f ServiceSecretFile) (uid int, chown bool) {
	if euid != 0 {
		return 0, false
	}
	return f.OwnerUID, true
}

// writeServiceSecretFile replaces dir/f.Name with body. The content goes to a new temporary
// file in the same directory (created exclusively, mode 0600) that is renamed over the
// destination: a reader never sees a half-written file, and a symbolic link planted at the
// destination is replaced, not followed.
func writeServiceSecretFile(dir string, f ServiceSecretFile, body []byte, euid int) error {
	dest := filepath.Join(dir, f.Name)
	// The temporary name also ends in ".env", so a leftover stays git-ignored (secrets/*.env).
	tmp, err := os.CreateTemp(dir, ".tmp-*-"+f.Name)
	if err != nil {
		return fmt.Errorf("service secrets: %s: %w", f.Name, err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(serviceSecretsFileMode); err != nil {
		return fmt.Errorf("service secrets: %s: %w", f.Name, err)
	}
	if uid, chown := serviceSecretOwner(euid, f); chown {
		// A refused chown (root without CAP_CHOWN) is not fatal, as in the bash writer: the
		// Docker daemon is the only host reader and the file is 0600 either way.
		if err := tmp.Chown(uid, uid); err != nil && !os.IsPermission(err) {
			return fmt.Errorf("service secrets: %s: owner %d: %w", f.Name, uid, err)
		}
	}
	if _, err := tmp.Write(body); err != nil {
		return fmt.Errorf("service secrets: %s: %w", f.Name, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("service secrets: %s: %w", f.Name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("service secrets: %s: %w", f.Name, err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return fmt.Errorf("service secrets: %s: %w", f.Name, err)
	}
	done = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
