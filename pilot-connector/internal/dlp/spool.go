package dlp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

var spoolMu sync.Mutex

func spoolPath() string {
	return filepath.Join(state.Dir(), "dlp-spool.jsonl.enc")
}

func deriveKey(deviceToken string) []byte {
	sum := sha256.Sum256([]byte("swg-dlp-spool-v1|" + deviceToken))
	return sum[:]
}

func AppendSpool(deviceToken string, ev Event) error {
	spoolMu.Lock()
	defer spoolMu.Unlock()
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	existing, _ := os.ReadFile(spoolPath())
	plain := existing
	if len(existing) > 0 {
		dec, err := decrypt(existing, deriveKey(deviceToken))
		if err == nil {
			plain = dec
		} else {
			// Corrupt spool — start fresh but keep a .bak
			_ = os.WriteFile(spoolPath()+".bak", existing, 0o600)
			plain = nil
		}
	}
	plain = append(plain, line...)
	enc, err := encrypt(plain, deriveKey(deviceToken))
	if err != nil {
		return err
	}
	return os.WriteFile(spoolPath(), enc, 0o600)
}

func LoadSpool(deviceToken string) ([]Event, error) {
	spoolMu.Lock()
	defer spoolMu.Unlock()
	raw, err := os.ReadFile(spoolPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	plain, err := decrypt(raw, deriveKey(deviceToken))
	if err != nil {
		return nil, err
	}
	var out []Event
	for _, line := range splitLines(plain) {
		if len(line) == 0 {
			continue
		}
		var ev Event
		if json.Unmarshal(line, &ev) == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

func ClearSpool() error {
	spoolMu.Lock()
	defer spoolMu.Unlock()
	return os.Remove(spoolPath())
}

func splitLines(b []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			lines = append(lines, b[start:i])
			start = i + 1
		}
	}
	if start < len(b) {
		lines = append(lines, b[start:])
	}
	return lines
}

func encrypt(plain, key []byte) ([]byte, error) {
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

func decrypt(blob, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, errors.New("spool too short")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}
