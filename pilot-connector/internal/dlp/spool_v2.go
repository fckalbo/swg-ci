package dlp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Spool v2: append-only length-prefixed encrypted records (no full-file rewrite per event).

var spoolV2Mu sync.Mutex

func spoolV2Path() string {
	return filepath.Join(state.Dir(), "dlp-spool.v2.enc")
}

func spoolKey(deviceToken string) []byte {
	sum := sha256.Sum256([]byte("swg-dlp-spool-v2|" + deviceToken))
	return sum[:]
}

// AppendSpoolV2 appends one encrypted record.
func AppendSpoolV2(deviceToken string, ev Event) error {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	rec, err := sealRecord(line, spoolKey(deviceToken))
	if err != nil {
		return err
	}
	f, err := os.OpenFile(spoolV2Path(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return writeFrame(f, rec)
}

// LoadSpoolV2 decrypts all records.
func LoadSpoolV2(deviceToken string) ([]Event, error) {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	raw, err := os.ReadFile(spoolV2Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Fall back to legacy v1 spool for migration.
			return LoadSpool(deviceToken)
		}
		return nil, err
	}
	key := spoolKey(deviceToken)
	var out []Event
	for len(raw) >= 4 {
		n := binary.BigEndian.Uint32(raw[:4])
		raw = raw[4:]
		if int(n) > len(raw) {
			break
		}
		rec := raw[:n]
		raw = raw[n:]
		plain, err := openRecord(rec, key)
		if err != nil {
			continue
		}
		var ev Event
		if json.Unmarshal(plain, &ev) == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

// ClearSpoolV2 removes v2 and legacy v1 spools.
func ClearSpoolV2() error {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	_ = os.Remove(spoolV2Path())
	_ = os.Remove(spoolPath())
	return nil
}

func writeFrame(w io.Writer, rec []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(rec)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(rec)
	return err
}

func sealRecord(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func openRecord(blob, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, errors.New("record too short")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}
