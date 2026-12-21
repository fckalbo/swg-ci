// Package dlptest writes DLP spool files the way earlier agents wrote them, for tests in other
// packages (enrol, reconcile). It re-implements the legacy format on purpose: an independent
// oracle, not a call into internal/dlp.
package dlptest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// LegacyV2Path is the token-keyed spool of agents up to a9e65f52.
func LegacyV2Path(stateDir string) string { return filepath.Join(stateDir, "dlp-spool.v2.enc") }

// CurrentPath is the device-keyed spool (dlp-spool.v3.enc).
func CurrentPath(stateDir string) string { return filepath.Join(stateDir, "dlp-spool.v3.enc") }

// WriteLegacyV2 appends one record per file name, sealed with sha256("swg-dlp-spool-v2|"+token).
func WriteLegacyV2(t testing.TB, stateDir, token string, fileNames ...string) {
	t.Helper()
	key := sha256.Sum256([]byte("swg-dlp-spool-v2|" + token))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(LegacyV2Path(stateDir), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, n := range fileNames {
		line, _ := json.Marshal(map[string]string{"path": `C:\u\` + n, "file_name": n, "dest_class": "usb", "action": "copy"})
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		rec := gcm.Seal(nonce, nonce, line, nil)
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(rec)))
		if _, err := f.Write(append(hdr[:], rec...)); err != nil {
			t.Fatal(err)
		}
	}
}

// BlockCurrentSpool puts a directory where the device-keyed spool goes, so a migration cannot
// write it (stands in for a full disk). The returned func removes the block.
func BlockCurrentSpool(t testing.TB, stateDir string) func() {
	t.Helper()
	if err := os.MkdirAll(CurrentPath(stateDir), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(CurrentPath(stateDir)); err != nil {
			t.Fatal(err)
		}
	}
}
