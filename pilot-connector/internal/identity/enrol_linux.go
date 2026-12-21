//go:build linux

package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX round 3 (core review P2): Save, then SavePin, then PatchKeys were three writes; a
// failure after the first one reported the enrolment failed while its device token stayed on
// disk, without its pin (it would load under the weaker never-pinned rule, ErrNoPin). The Linux
// enrolment writes all of it in one state.json write (temp file + rename): either the new
// identity, its pin and the reset are on disk, or nothing of them is. Not built for Windows.

// resetOnEnrolKeys: a new enrolment starts the anti-replay marks and the cached desired state
// again (as the Windows enrol, F-115).
var resetOnEnrolKeys = map[string]struct{}{"signed_counters": {}}

// SaveEnrolment writes a new enrolment: the device identity with its protected token, the
// appliance pin, and no signed counters, applied version or cached desired state. One write.
func (s *Store) SaveEnrolment(ctx context.Context, id ports.Identity, p pin.Pin) error {
	_ = ctx
	if err := p.Validate(); err != nil {
		return fmt.Errorf("appliance pin: %w", err)
	}
	if id.DeviceToken == "" || s.ProtectToken == nil {
		return errors.New("device token not saved: no token, or no protector to keep it at rest")
	}
	f := fileShape{
		DeviceID:        id.DeviceID,
		Server:          id.Server,
		LastHeartbeat:   id.LastHB,
		CACertPath:      id.CACertPath,
		AppliancePinned: p.BoxKeySHA256,
	}
	enc, err := s.ProtectToken([]byte(id.DeviceToken))
	if err != nil {
		return fmt.Errorf("device token not saved: it could not be protected at rest (%v), and the Linux agent never writes it in clear", err)
	}
	f.DeviceTokenEnc = enc
	plainPin, err := json.Marshal(p)
	if err != nil {
		return err
	}
	// As SavePin: protected like the token; in clear when the protector fails (it holds hashes
	// and the public box key, no secret).
	if pinEnc, err := s.ProtectToken(plainPin); err == nil {
		f.AppliancePinEnc = pinEnc
	} else {
		f.AppliancePin = plainPin
	}
	typed, err := json.Marshal(f)
	if err != nil {
		return err
	}
	var overlay map[string]any
	if err := json.Unmarshal(typed, &overlay); err != nil {
		return err
	}
	// Keys this store does not own are kept (as Save), except the reset ones; every owned key
	// comes from this enrolment only (applied_version and desired_state_json are not carried).
	existing := readIdentityObject(s.path())
	merged := make(map[string]any, len(existing)+len(overlay))
	for k, v := range existing {
		_, known := knownIdentityKeys[k]
		_, reset := resetOnEnrolKeys[k]
		if !known && !reset {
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
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	return state.WriteAtomic(s.path(), raw, 0o600)
}
