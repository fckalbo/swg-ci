package identity

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Store implements ports.IdentityStore with optional DPAPI token protection.
type Store struct {
	// ProtectToken, when non-nil, encrypts device_token at rest (Windows DPAPI).
	ProtectToken   func(plain []byte) ([]byte, error)
	UnprotectToken func(blob []byte) ([]byte, error)
}

// protectorsHook, when set by tests, replaces platformProtectors (F-208 stand-in for DPAPI).
var protectorsHook func() (protect func([]byte) ([]byte, error), unprotect func([]byte) ([]byte, error))

// SetProtectorsForTest installs a DPAPI stand-in for enrolment/load tests (F-208).
func SetProtectorsForTest(protect func([]byte) ([]byte, error), unprotect func([]byte) ([]byte, error)) {
	protectorsHook = func() (func([]byte) ([]byte, error), func([]byte) ([]byte, error)) {
		return protect, unprotect
	}
}

// ClearProtectorsForTest restores platformProtectors.
func ClearProtectorsForTest() { protectorsHook = nil }

func NewStore() *Store {
	s := &Store{}
	if protectorsHook != nil {
		s.ProtectToken, s.UnprotectToken = protectorsHook()
	} else {
		s.ProtectToken, s.UnprotectToken = platformProtectors()
	}
	return s
}

type fileShape struct {
	DeviceID         string `json:"device_id,omitempty"`
	DeviceToken      string `json:"device_token,omitempty"`
	DeviceTokenEnc   []byte `json:"device_token_enc,omitempty"`
	Server           string `json:"server,omitempty"`
	LastHeartbeat    string `json:"last_heartbeat,omitempty"`
	CACertPath       string `json:"ca_cert_path,omitempty"`
	AppliedVersion   int64  `json:"applied_version,omitempty"`
	DesiredStateJSON string `json:"desired_state_json,omitempty"`
	// Appliance pin (pin.go): written only by SavePin.
	AppliancePin    json.RawMessage `json:"appliance_pin,omitempty"`
	AppliancePinEnc []byte          `json:"appliance_pin_enc,omitempty"`
	AppliancePinned string          `json:"appliance_pinned,omitempty"`
}

// knownIdentityKeys are typed fileShape fields. Save copies any other JSON key
// through (signed_counters, future flags) the same way state.Save / PatchKeys do.
var knownIdentityKeys = map[string]struct{}{
	"device_id":          {},
	"device_token":       {},
	"device_token_enc":   {},
	"server":             {},
	"last_heartbeat":     {},
	"ca_cert_path":       {},
	"applied_version":    {},
	"desired_state_json": {},
	"appliance_pin":      {},
	"appliance_pin_enc":  {},
	"appliance_pinned":   {},
}

// CurrentDeviceToken returns the enrolled device token through the store, which decrypts the
// protected copy. Since F-208 state.json keeps no clear token, so no reader may use
// state.File.DeviceToken directly (W5 WIN11 sitting: DLP flush, tray and heartbeat said
// "not enrolled"). Empty when not enrolled or unreadable.
func CurrentDeviceToken() string {
	id, err := NewStore().Load(context.Background())
	if err != nil {
		return ""
	}
	return id.DeviceToken
}

func (s *Store) path() string {
	return filepath.Join(state.Dir(), "state.json")
}

func (s *Store) Load(ctx context.Context) (ports.Identity, error) {
	_ = ctx
	raw, err := os.ReadFile(s.path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Fall back to legacy state package shape.
			f, err2 := state.Load()
			if err2 != nil {
				return ports.Identity{}, err2
			}
			return ports.Identity{
				DeviceID:    f.DeviceID,
				DeviceToken: f.DeviceToken,
				Server:      f.Server,
				CACertPath:  f.CACertPath,
				LastHB:      f.LastHeartbeat,
			}, nil
		}
		return ports.Identity{}, err
	}
	var f fileShape
	if err := json.Unmarshal(raw, &f); err != nil {
		return ports.Identity{}, err
	}
	token := f.DeviceToken
	hadClear := strings.TrimSpace(f.DeviceToken) != ""
	if len(f.DeviceTokenEnc) > 0 && s.UnprotectToken != nil {
		plain, err := s.UnprotectToken(f.DeviceTokenEnc)
		if err == nil {
			token = string(plain)
		}
	}
	id := ports.Identity{
		DeviceID:    f.DeviceID,
		DeviceToken: token,
		Server:      f.Server,
		CACertPath:  f.CACertPath,
		LastHB:      f.LastHeartbeat,
	}
	// F-208: migrate a clear token found at load to the protected form and drop the clear copy.
	if hadClear && s.ProtectToken != nil && token != "" {
		if err := s.Save(ctx, id); err != nil {
			return id, err
		}
	}
	return id, nil
}

func (s *Store) Save(ctx context.Context, id ports.Identity) error {
	_ = ctx
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	existing := readIdentityObject(s.path())
	f := fileShape{
		DeviceID:      id.DeviceID,
		Server:        id.Server,
		LastHeartbeat: id.LastHB,
		CACertPath:    id.CACertPath,
	}
	// The appliance pin is written only by SavePin; every identity write keeps it.
	// applied_version / desired_state_json are owned keys — copy them or they drop.
	if raw, err := os.ReadFile(s.path()); err == nil {
		var prev fileShape
		if json.Unmarshal(raw, &prev) == nil {
			f.AppliancePin, f.AppliancePinEnc, f.AppliancePinned = prev.AppliancePin, prev.AppliancePinEnc, prev.AppliancePinned
			f.AppliedVersion = prev.AppliedVersion
			f.DesiredStateJSON = prev.DesiredStateJSON
		}
	}
	if id.DeviceToken != "" && s.ProtectToken != nil {
		enc, err := s.ProtectToken([]byte(id.DeviceToken))
		if err != nil {
			// Fall back to plaintext if DPAPI unavailable.
			f.DeviceToken = id.DeviceToken
		} else {
			// F-208: write only the protected form; never mirror the clear token.
			f.DeviceTokenEnc = enc
			f.DeviceToken = ""
		}
	} else {
		f.DeviceToken = id.DeviceToken
	}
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
		if _, known := knownIdentityKeys[k]; !known {
			merged[k] = v
		}
	}
	for k, v := range overlay {
		merged[k] = v
	}
	raw, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(s.path(), raw, 0o600)
}

func readIdentityObject(path string) map[string]any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return map[string]any{}
	}
	return m
}

// SetServer persists a new control-plane base URL without dropping the token.
func (s *Store) SetServer(ctx context.Context, url string) error {
	id, err := s.Load(ctx)
	if err != nil {
		return err
	}
	id.Server = strings.TrimRight(strings.TrimSpace(url), "/")
	return s.Save(ctx, id)
}

func (s *Store) Clear(ctx context.Context) error {
	id, err := s.Load(ctx)
	if err != nil {
		return err
	}
	id.DeviceID = ""
	id.DeviceToken = ""
	id.LastHB = ""
	return s.Save(ctx, id)
}

// TouchHeartbeat updates last_heartbeat in the secure store.
func (s *Store) TouchHeartbeat(ctx context.Context) error {
	id, err := s.Load(ctx)
	if err != nil {
		return err
	}
	id.LastHB = time.Now().UTC().Format(time.RFC3339)
	return s.Save(ctx, id)
}
