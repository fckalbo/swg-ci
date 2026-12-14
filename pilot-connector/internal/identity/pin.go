package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// state.json keys of the appliance pin. On Windows it is DPAPI-protected like device_token_enc;
// only SavePin writes it, and every other state write keeps it. pinRecordKey holds the pinned box
// key hash in clear: it says the agent was pinned, so a pin whose material is gone or unreadable is
// never mistaken for an agent that was never pinned (ErrNoPin), which has a weaker rule (F-002).
const (
	pinKey       = "appliance_pin"
	pinEncKey    = "appliance_pin_enc"
	pinRecordKey = "appliance_pinned"
)

// ErrNoPin: this agent was never pinned (enrolled before the pin, no box key in its install
// folder). It refuses CA, package and control-address orders, and takes the unsigned sections only
// over HTTPS verified against its recorded CA file.
var ErrNoPin = errors.New("no appliance pin (needs agent update)")

// ErrPinLost: this agent was pinned, but its pin is gone, unreadable or not the one it recorded.
// It refuses every order; it never falls back to the rule of ErrNoPin.
var ErrPinLost = errors.New("appliance pin lost")

// SavePin records the pin taken from the install bundle.
func (s *Store) SavePin(ctx context.Context, p pin.Pin) error {
	_ = ctx
	if err := p.Validate(); err != nil {
		return err
	}
	plain, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if s.ProtectToken != nil {
		if enc, err := s.ProtectToken(plain); err == nil {
			return state.PatchKeys(map[string]any{pinEncKey: enc, pinRecordKey: p.BoxKeySHA256}, pinKey)
		}
		// Same fallback as the token when DPAPI is unavailable.
	}
	return state.PatchKeys(map[string]any{pinKey: json.RawMessage(plain), pinRecordKey: p.BoxKeySHA256}, pinEncKey)
}

// RecordPin writes the "appliance_pinned" record for a pin saved before the record existed
// (round 1). Only that key is written (atomic, every other key kept, the token included). A pin
// that does not load is not recorded; a record already there is never changed.
func (s *Store) RecordPin(ctx context.Context) error {
	raw, err := os.ReadFile(s.path())
	if err != nil {
		return err
	}
	var f fileShape
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	if f.AppliancePinned != "" {
		return nil
	}
	p, err := s.LoadPin(ctx)
	if err != nil {
		return err
	}
	return state.PatchKeys(map[string]any{pinRecordKey: p.BoxKeySHA256})
}

// LoadPin returns the recorded pin; ErrNoPin when the agent was never pinned; an error wrapping
// ErrPinLost when it was pinned and the pin is gone, unreadable or another one.
func (s *Store) LoadPin(ctx context.Context) (pin.Pin, error) {
	_ = ctx
	raw, err := os.ReadFile(s.path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pin.Pin{}, ErrNoPin
		}
		return pin.Pin{}, err
	}
	var f fileShape
	if err := json.Unmarshal(raw, &f); err != nil {
		return pin.Pin{}, err
	}
	var plain []byte
	switch {
	case len(f.AppliancePinEnc) > 0:
		if s.UnprotectToken == nil {
			return pin.Pin{}, fmt.Errorf("%w: it is protected and cannot be read here", ErrPinLost)
		}
		plain, err = s.UnprotectToken(f.AppliancePinEnc)
		if err != nil {
			return pin.Pin{}, fmt.Errorf("%w: %v", ErrPinLost, err)
		}
	case len(f.AppliancePin) > 0 && string(f.AppliancePin) != "null":
		plain = f.AppliancePin
	case f.AppliancePinned != "":
		return pin.Pin{}, fmt.Errorf("%w: state.json says this agent pinned box key %s, and the pin is gone", ErrPinLost, f.AppliancePinned)
	default:
		return pin.Pin{}, ErrNoPin
	}
	var p pin.Pin
	if err := json.Unmarshal(plain, &p); err != nil {
		return pin.Pin{}, fmt.Errorf("%w: %v", ErrPinLost, err)
	}
	if err := p.Validate(); err != nil {
		return pin.Pin{}, fmt.Errorf("%w: %v", ErrPinLost, err)
	}
	// Pins saved before the record existed have none; any other mismatch is a replaced pin.
	if f.AppliancePinned != "" && f.AppliancePinned != p.BoxKeySHA256 {
		return pin.Pin{}, fmt.Errorf("%w: the pin is box key %s, state.json recorded %s", ErrPinLost, p.BoxKeySHA256, f.AppliancePinned)
	}
	return p, nil
}
