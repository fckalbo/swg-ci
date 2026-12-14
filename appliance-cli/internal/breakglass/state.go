package breakglass

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ActiveState is persisted while a bundle window is (or was) installed.
type ActiveState struct {
	Bundle      Bundle `json:"bundle"`
	InstalledAt string `json:"installed_at"`
	Revoked     bool   `json:"revoked,omitempty"`
}

var stateMu sync.Mutex

func activeStatePath() string {
	return filepath.Join(ResolveStateDir(), "active.json")
}

func noncesPath() string {
	return filepath.Join(ResolveStateDir(), "nonces.json")
}

// LoadActiveState returns active state or nil if none.
func LoadActiveState() (*ActiveState, error) {
	raw, err := os.ReadFile(activeStatePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st ActiveState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// SaveActiveState writes active bundle state.
func SaveActiveState(st *ActiveState) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	dir := ResolveStateDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(activeStatePath(), raw, 0o600)
}

// ClearActiveState removes active state file.
func ClearActiveState() error {
	stateMu.Lock()
	defer stateMu.Unlock()
	err := os.Remove(activeStatePath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// LoadUsedNonces returns nonce strings already consumed on this appliance.
func LoadUsedNonces() (map[string]struct{}, error) {
	raw, err := os.ReadFile(noncesPath())
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]struct{}{}, nil
		}
		return nil, err
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(list))
	for _, n := range list {
		out[n] = struct{}{}
	}
	return out, nil
}

// RecordNonce appends nonce to the used list (idempotent).
func RecordNonce(nonce string) error {
	stateMu.Lock()
	defer stateMu.Unlock()
	dir := ResolveStateDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	used, err := LoadUsedNonces()
	if err != nil {
		return err
	}
	if _, ok := used[nonce]; ok {
		return nil
	}
	used[nonce] = struct{}{}
	list := make([]string, 0, len(used))
	for k := range used {
		list = append(list, k)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return os.WriteFile(noncesPath(), raw, 0o600)
}

// NonceUsed reports whether nonce was already installed.
func NonceUsed(nonce string) (bool, error) {
	used, err := LoadUsedNonces()
	if err != nil {
		return false, err
	}
	_, ok := used[nonce]
	return ok, nil
}

// ErrNoActiveBundle is returned when revoke/close has nothing to do.
var ErrNoActiveBundle = errors.New("no active breakglass bundle")

func activeBundleIsCurrent(st *ActiveState) bool {
	if st == nil {
		return false
	}
	if st.Revoked {
		return false
	}
	return true
}

func ensureCanInstall(now time.Time) error {
	st, err := LoadActiveState()
	if err != nil {
		return err
	}
	if st != nil && WindowActive(st, now) {
		return &ActiveWindowError{NotAfter: st.Bundle.NotAfter}
	}
	return nil
}

func formatActiveSummary(st *ActiveState) string {
	if st == nil {
		return "inactive"
	}
	return fmt.Sprintf("case=%s appliance=%s not_before=%s not_after=%s",
		st.Bundle.CaseID, st.Bundle.ApplianceID, st.Bundle.NotBefore, st.Bundle.NotAfter)
}
