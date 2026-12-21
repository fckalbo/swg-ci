package dlp

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// AG-01: the spool key is a per-device random key, created once and kept across token renewals
// and re-enrolments. It is protected like the device token (identity.Store protectors: DPAPI
// machine scope on Windows, the same mechanism as device_token_enc; clear 0600 where the token
// is clear too). It never derives from the rotating device token.

const spoolKeyLen = 32

type spoolKeyFile struct {
	V      int    `json:"v"`
	KeyEnc []byte `json:"key_enc,omitempty"`
	Key    []byte `json:"key,omitempty"`
	// Legacy holds token-derived keys of legacy spool files that could not be migrated before the
	// token changed (round 3). Never the token itself; protected like the device key.
	Legacy []legacyKey `json:"legacy,omitempty"`
}

// legacyKey is the derived key of a legacy spool file: kind "v2" (dlp-spool.v2.enc) or "v1".
type legacyKey struct {
	Kind   string `json:"kind"`
	KeyEnc []byte `json:"key_enc,omitempty"`
	Key    []byte `json:"key,omitempty"`
}

// maxLegacyKeys bounds the legacy keys kept: one per failed token change, oldest dropped first.
// Each is dropped once its legacy file is migrated or quarantined.
const maxLegacyKeys = 4

func spoolKeyPath() string {
	return filepath.Join(state.Dir(), "dlp-spool.key")
}

// loadOrCreateSpoolKey returns the device spool key, creating it on first use. A key file that
// exists but cannot be opened is an error: it is never replaced, or every record under it
// would become unreadable.
func loadOrCreateSpoolKey() ([]byte, error) {
	raw, err := os.ReadFile(spoolKeyPath())
	if err == nil {
		return decodeSpoolKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, spoolKeyLen)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	blob, err := encodeSpoolKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return nil, err
	}
	// Write a temp file then hard-link it into place: the link fails if another process created
	// the key first, and a reader never sees a half-written key file.
	tmp, err := os.CreateTemp(state.Dir(), ".dlp-spool-key-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmpName, spoolKeyPath()); err != nil {
		if errors.Is(err, os.ErrExist) {
			raw, rerr := os.ReadFile(spoolKeyPath())
			if rerr != nil {
				return nil, rerr
			}
			return decodeSpoolKey(raw)
		}
		return nil, err
	}
	return key, nil
}

func encodeSpoolKey(key []byte) ([]byte, error) {
	f := spoolKeyFile{V: 1}
	f.KeyEnc, f.Key = protectKey(key)
	return json.Marshal(f)
}

// protectKey returns the protected form, or the clear key where the device token is clear too
// (no protector, or DPAPI unavailable: the identity.Store.Save fallback).
func protectKey(key []byte) (enc, clear []byte) {
	if protect := identity.NewStore().ProtectToken; protect != nil {
		if e, err := protect(key); err == nil && len(e) > 0 {
			return e, nil
		}
	}
	return nil, key
}

func unprotectKey(enc, clear []byte) ([]byte, error) {
	if len(enc) == 0 {
		return clear, nil
	}
	unprotect := identity.NewStore().UnprotectToken
	if unprotect == nil {
		return nil, errors.New("key is protected but no unprotector is available")
	}
	return unprotect(enc)
}

func readSpoolKeyFile() (spoolKeyFile, error) {
	var f spoolKeyFile
	raw, err := os.ReadFile(spoolKeyPath())
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return f, fmt.Errorf("dlp spool key unreadable: %w", err)
	}
	return f, nil
}

func writeSpoolKeyFile(f spoolKeyFile) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return state.WriteAtomic(spoolKeyPath(), raw, 0o600)
}

// saveLegacyKeys keeps keys (kind -> derived key) in dlp-spool.key so the records of a legacy
// file stay readable after the token changes. The device key bytes are kept as they are, even if
// they cannot be opened right now. Callers hold spoolV2Mu.
func saveLegacyKeys(keys map[string][]byte) error {
	if len(keys) == 0 {
		return nil
	}
	f, err := readSpoolKeyFile()
	if errors.Is(err, os.ErrNotExist) {
		// Never write a key file without its device key: create that first.
		if _, cerr := loadOrCreateSpoolKey(); cerr != nil {
			return cerr
		}
		f, err = readSpoolKeyFile()
	}
	if err != nil {
		return err
	}
	for _, kind := range []string{"v2", "v1"} {
		key, ok := keys[kind]
		if !ok {
			continue
		}
		dup := false
		for _, have := range legacyKeysFrom(f, kind) {
			if string(have) == string(key) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		enc, clear := protectKey(key)
		f.Legacy = append(f.Legacy, legacyKey{Kind: kind, KeyEnc: enc, Key: clear})
	}
	if len(f.Legacy) > maxLegacyKeys {
		f.Legacy = f.Legacy[len(f.Legacy)-maxLegacyKeys:]
	}
	return writeSpoolKeyFile(f)
}

// loadLegacyKeys returns the saved legacy keys of one kind (unopenable entries are skipped).
func loadLegacyKeys(kind string) [][]byte {
	f, err := readSpoolKeyFile()
	if err != nil {
		return nil
	}
	return legacyKeysFrom(f, kind)
}

func legacyKeysFrom(f spoolKeyFile, kind string) [][]byte {
	var out [][]byte
	for _, lk := range f.Legacy {
		if lk.Kind != kind {
			continue
		}
		if key, err := unprotectKey(lk.KeyEnc, lk.Key); err == nil && len(key) == spoolKeyLen {
			out = append(out, key)
		}
	}
	return out
}

// pruneLegacyKeys drops the legacy keys of kinds whose legacy file is gone (migrated or
// quarantined). Best effort: a key left behind is only tried again.
func pruneLegacyKeys(gone map[string]bool) {
	f, err := readSpoolKeyFile()
	if err != nil || len(f.Legacy) == 0 {
		return
	}
	kept := f.Legacy[:0]
	for _, lk := range f.Legacy {
		if !gone[lk.Kind] {
			kept = append(kept, lk)
		}
	}
	if len(kept) == len(f.Legacy) {
		return
	}
	f.Legacy = kept
	if err := writeSpoolKeyFile(f); err != nil {
		log.Printf("dlp spool: legacy keys not pruned: %v", err)
	}
}

func decodeSpoolKey(raw []byte) ([]byte, error) {
	var f spoolKeyFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("dlp spool key unreadable: %w", err)
	}
	key, err := unprotectKey(f.KeyEnc, f.Key)
	if err != nil {
		return nil, fmt.Errorf("dlp spool key: %w", err)
	}
	if len(key) != spoolKeyLen {
		return nil, errors.New("dlp spool key has the wrong length")
	}
	return key, nil
}
