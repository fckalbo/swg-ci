//go:build linux

package identity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// W7-LINUX L1 parity row 6: the protector of the device token (and the appliance pin) at rest.
//
//   - systemd-creds when the agent runs as root and /usr/bin/systemd-creds is there (systemd 250
//     and later: Debian 12, Ubuntu 24.04). The value is sealed to the TPM2 and the host key
//     (/var/lib/systemd/credential.secret, root 0400) when the PC has a TPM2, else to the host key.
//     The TPM2 seal binds no PCR: a Secure Boot db/dbx update must not lose the token. A TPM2 that
//     fails falls back to the host key; nothing else (never the "null" key, never clear text).
//   - P1a's owner-only key file only when systemd-creds is absent (Ubuntu 22.04, systemd 249).
//     When systemd-creds is present and fails, the save is refused (store_noclear_linux.go).
//
// A sealed value is read back before it is used. The value goes to systemd-creds on stdin, never
// on its command line. Blobs carry credsMagic; a key-file blob (blobMagic) still opens, so a PC
// that enrolled before systemd-creds arrived keeps its token and is resealed on the next save.

const (
	credsPath    = "/usr/bin/systemd-creds"
	credsName    = "amastan-agent-state"
	credsTimeout = 20 * time.Second // a TPM2 seal takes well under a second; a hung TPM must not hang the agent
)

var credsMagic = []byte("AMC1")

// Swapped by tests: the tests never run the real systemd-creds.
var (
	credsAvailable = defaultCredsAvailable
	credsRun       = defaultCredsRun
	tpm2Present    = defaultTPM2Present
)

// defaultCredsAvailable: root (the host key and the TPM are root's) and a systemd-creds binary
// that is root's and that nobody else can replace.
func defaultCredsAvailable() bool {
	if os.Geteuid() != 0 {
		return false
	}
	fi, err := os.Lstat(credsPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// defaultTPM2Present: a TPM 2.0 the kernel exposes through the resource manager, that root can
// open without CAP_DAC_OVERRIDE (the unit's bounding set is CAP_NET_ADMIN only). Where a udev rule
// gives /dev/tpmrm0 to the tss group (0660), the service could not open what the enrol command
// sealed, so the host key is used instead.
func defaultTPM2Present() bool {
	raw, err := os.ReadFile("/sys/class/tpm/tpm0/tpm_version_major")
	if err != nil || strings.TrimSpace(string(raw)) != "2" {
		return false
	}
	fi, err := os.Stat("/dev/tpmrm0")
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o600 == 0o600
}

func defaultCredsRun(ctx context.Context, args []string, stdin []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, credsTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, credsPath, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("systemd-creds %s: %v: %s", args[0], err, msg)
	}
	return out.Bytes(), nil
}

// linuxProtect / linuxUnprotect are the Linux platformProtectors.
func linuxProtect(plain []byte) ([]byte, error) {
	if !credsAvailable() {
		return keyFileProtect(plain)
	}
	out, err := credsSeal(plain)
	if err != nil {
		lastProtectFailure.Store(err.Error())
	} else {
		lastProtectFailure.Store("")
	}
	return out, err
}

func linuxUnprotect(blob []byte) ([]byte, error) {
	if bytes.HasPrefix(blob, credsMagic) {
		return credsOpen(blob)
	}
	return keyFileUnprotect(blob)
}

// The agent loads its identity on every tick; one systemd-creds (and TPM2) run per load would be
// waste. A blob this process sealed or opened is remembered with its value, in memory only.
var credsCache struct {
	sync.Mutex
	byBlob  map[[32]byte][]byte
	byPlain map[[32]byte][]byte
}

func cacheReset() {
	credsCache.Lock()
	defer credsCache.Unlock()
	credsCache.byBlob, credsCache.byPlain = nil, nil
}

func cacheRemember(blob, plain []byte) {
	credsCache.Lock()
	defer credsCache.Unlock()
	if credsCache.byBlob == nil || len(credsCache.byBlob) >= 8 {
		credsCache.byBlob, credsCache.byPlain = map[[32]byte][]byte{}, map[[32]byte][]byte{}
	}
	credsCache.byBlob[sha256.Sum256(blob)] = append([]byte(nil), plain...)
	credsCache.byPlain[sha256.Sum256(plain)] = append([]byte(nil), blob...)
}

func credsSeal(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	credsCache.Lock()
	cached, ok := credsCache.byPlain[sha256.Sum256(plain)]
	credsCache.Unlock()
	if ok {
		return append([]byte(nil), cached...), nil
	}
	ctx := context.Background()
	keys := []string{"host"}
	if tpm2Present() {
		keys = []string{"host+tpm2", "host"}
	}
	var errs []string
	for _, key := range keys {
		args := []string{"encrypt", "--name=" + credsName, "--with-key=" + key}
		if strings.Contains(key, "tpm2") {
			args = append(args, "--tpm2-pcrs=")
		}
		args = append(args, "-", "-")
		sealed, err := credsRun(ctx, args, plain)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		// Read it back before it replaces anything.
		back, err := credsRun(ctx, []string{"decrypt", "--name=" + credsName, "-", "-"}, sealed)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if !bytes.Equal(back, plain) {
			errs = append(errs, "systemd-creds: the sealed value does not read back")
			continue
		}
		blob := append(append([]byte{}, credsMagic...), sealed...)
		cacheRemember(blob, plain)
		return blob, nil
	}
	return nil, errors.New("systemd-creds could not seal the value: " + strings.Join(errs, "; "))
}

func credsOpen(blob []byte) ([]byte, error) {
	credsCache.Lock()
	cached, ok := credsCache.byBlob[sha256.Sum256(blob)]
	credsCache.Unlock()
	if ok {
		return append([]byte(nil), cached...), nil
	}
	if !credsAvailable() {
		return nil, errors.New("protected value is sealed with systemd-creds, which this process cannot use (not root, or systemd-creds absent)")
	}
	plain, err := credsRun(context.Background(), []string{"decrypt", "--name=" + credsName, "-", "-"}, blob[len(credsMagic):])
	if err != nil {
		return nil, err
	}
	cacheRemember(blob, plain)
	return plain, nil
}

// LinuxProtector names what protects the token on this PC now (for `amastan-agent status` and the
// report): systemd-creds with or without the TPM2, or the owner-only key file.
func LinuxProtector() string {
	if credsAvailable() {
		if tpm2Present() {
			return "systemd-creds (host+tpm2, falls back to host)"
		}
		return "systemd-creds (host key)"
	}
	return "owner-only key file " + tokenKeyPath()
}
