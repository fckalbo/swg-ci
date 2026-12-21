//go:build linux

package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// The Linux counterpart of DPAPI LOCAL_MACHINE when systemd-creds is absent (W7-LINUX P1a; L1
// made systemd-creds the protector when present, protect_creds_linux.go): the device token (and the
// appliance pin) are kept in state.json as AES-256-GCM blobs under a 32-byte key in a separate
// file next to it, readable by its owner only. Like DPAPI LOCAL_MACHINE this keeps the token out
// of a state.json that is copied, backed up or attached on its own; it does not stand against root
// on the PC or a copy of the whole state folder (the key goes with it). No new dependency.
//
// tokenKeyFile must never go into a support bundle.
const tokenKeyFile = "device-token.key"

// blobMagic marks a blob of this scheme; tokenAAD binds it to its purpose.
var (
	blobMagic = []byte("AMK1")
	tokenAAD  = []byte("amastan-agent state.json protected value v1")
)

func platformProtectors() (protect func([]byte) ([]byte, error), unprotect func([]byte) ([]byte, error)) {
	return linuxProtect, linuxUnprotect // systemd-creds when present (protect_creds_linux.go), else the key file
}

func tokenKeyPath() string { return filepath.Join(state.Dir(), tokenKeyFile) }

// loadTokenKey reads the key and refuses one that is not a plain file (a symlink is not followed),
// not owned by this process's user, readable or writable by anyone else, or not 32 bytes.
func loadTokenKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("token key %s is a symlink", path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("token key %s is not a regular file", path)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("token key %s has mode %#o, others may read or write it", path, perm)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("token key %s: owner unknown", path)
	}
	if int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("token key %s is owned by uid %d, not by this agent (uid %d)", path, st.Uid, os.Geteuid())
	}
	key, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("token key %s is %d bytes, want 32", path, len(key))
	}
	return key, nil
}

// keyForWrite returns the key to protect a new value with. A missing key is created. A key that
// is refused is never used again: it is replaced by a new owner-only key, so a value is never
// written in clear because of it (the store's fallback); what the old key protected was already
// refused on load (re-enrol).
func keyForWrite() ([]byte, error) {
	path := tokenKeyPath()
	key, err := loadTokenKey(path)
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		log.Printf("swg-agent: %v; replacing it with a new key", err)
	}
	return newTokenKey(path)
}

// newTokenKey writes a fresh key owner-only (0600 at creation, then renamed over the old name, so
// the name never points at a key someone else could read) and reads it back through the checks.
func newTokenKey(path string) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".token-key-*") // created 0600
	if err != nil {
		return nil, err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(key); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(name, path); err != nil {
		return nil, err
	}
	got, err := loadTokenKey(path)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(got, key) {
		return nil, fmt.Errorf("token key %s changed while it was written", path)
	}
	return key, nil
}

// keyFileProtect seals plain under the token key and records why it could not, for the refusal in
// store_noclear_linux.go (the store never writes the token in clear on Linux, W7-LINUX R2).
func keyFileProtect(plain []byte) ([]byte, error) {
	out, err := keyFileSeal(plain)
	if err != nil {
		lastProtectFailure.Store(err.Error())
	} else {
		lastProtectFailure.Store("")
	}
	return out, err
}

func keyFileSeal(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	key, err := keyForWrite()
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := append(append(append([]byte{}, blobMagic...), nonce...), gcm.Seal(nil, nonce, plain, tokenAAD)...)
	return out, nil
}

func keyFileUnprotect(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	key, err := loadTokenKey(tokenKeyPath())
	if err != nil {
		log.Printf("swg-agent: protected state refused: %v", err)
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(blob, blobMagic) || len(blob) < len(blobMagic)+gcm.NonceSize() {
		return nil, errors.New("protected value is not of this agent's Linux format")
	}
	body := blob[len(blobMagic):]
	nonce, sealed := body[:gcm.NonceSize()], body[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, sealed, tokenAAD)
	if err != nil {
		return nil, errors.New("protected value does not open with the token key")
	}
	return plain, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
