package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// File holds persisted pilot connector credentials and metadata.
// Extra JSON keys (identity DPAPI fields, future flags) are preserved on Save.
type File struct {
	DeviceID         string `json:"device_id,omitempty"`
	DeviceToken      string `json:"device_token,omitempty"`
	DeviceTokenEnc   []byte `json:"device_token_enc,omitempty"`
	Server           string `json:"server,omitempty"`
	LastHeartbeat    string `json:"last_heartbeat,omitempty"`
	CACertPath       string `json:"ca_cert_path,omitempty"`
	AppliedVersion   int64  `json:"applied_version,omitempty"`
	DesiredStateJSON string `json:"desired_state_json,omitempty"`
}

// knownFileKeys are typed File fields. Save copies any other JSON key through
// so identity.Store extras survive CA path / heartbeat writes.
var knownFileKeys = map[string]struct{}{
	"device_id":          {},
	"device_token":       {},
	"device_token_enc":   {},
	"server":             {},
	"last_heartbeat":     {},
	"ca_cert_path":       {},
	"applied_version":    {},
	"desired_state_json": {},
}

func Dir() string {
	if v := os.Getenv("PILOT_STATE_DIR"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".config/ai-swg-pilot"
	}
	return filepath.Join(home, ".config", "ai-swg-pilot")
}

func Path() string {
	return filepath.Join(Dir(), "state.json")
}

func Load() (File, error) {
	path := Path()
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return File{}, nil
		}
		return File{}, err
	}
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return File{}, err
	}
	return f, nil
}

func readRawObject() map[string]any {
	raw, err := os.ReadFile(Path())
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return map[string]any{}
	}
	return m
}

func writeRawObject(m map[string]any) error {
	dir := Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(Path(), raw, 0o600)
}

func Save(f File) error {
	existing := readRawObject()
	typed, err := json.Marshal(f)
	if err != nil {
		return err
	}
	var overlay map[string]any
	if err := json.Unmarshal(typed, &overlay); err != nil {
		return err
	}
	merged := make(map[string]any, len(existing)+len(overlay))
	for k, v := range existing {
		if _, known := knownFileKeys[k]; !known {
			merged[k] = v
		}
	}
	for k, v := range overlay {
		merged[k] = v
	}
	return writeRawObject(merged)
}

// WriteAtomic writes path via a sibling temp file then rename.
func WriteAtomic(path string, raw []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		// Windows may reject Chmod; still rename.
		_ = err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func ClearEnrollment() error {
	f, err := Load()
	if err != nil {
		return err
	}
	f.DeviceID = ""
	f.DeviceToken = ""
	f.DeviceTokenEnc = nil
	f.LastHeartbeat = ""
	return Save(f)
}

func TouchHeartbeat() error {
	f, err := Load()
	if err != nil {
		return err
	}
	f.LastHeartbeat = time.Now().UTC().Format(time.RFC3339)
	return Save(f)
}

// SaveCACertPath records the pinned CA path used for control-plane TLS.
// Only that key is patched so DPAPI device_token_enc and unknown fields stay.
func SaveCACertPath(path string) error {
	m := readRawObject()
	if path == "" {
		delete(m, "ca_cert_path")
	} else {
		m["ca_cert_path"] = path
	}
	return writeRawObject(m)
}

// PatchKeys sets and deletes top-level keys only, like SaveCACertPath (the appliance pin).
func PatchKeys(set map[string]any, del ...string) error {
	m := readRawObject()
	for _, k := range del {
		delete(m, k)
	}
	for k, v := range set {
		m[k] = v
	}
	return writeRawObject(m)
}
