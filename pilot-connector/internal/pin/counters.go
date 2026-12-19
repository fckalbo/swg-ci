package pin

import (
	"encoding/json"
	"os"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// counterMu is process-wide so every Accept caller serialises the read–modify–write of
// signed_counters, even when each call site constructs its own CounterStore value.
var counterMu sync.Mutex

// processCounters is the shared store Accept paths should use (pin.Counters()).
var processCounters = &CounterStore{}

// CounterStore persists the highest accepted signing counter per kind (F-115).
// The mutex is package-level: two CounterStore values still share one lock.
type CounterStore struct{}

// Counters returns the process-wide CounterStore used by Accept* apply paths.
func Counters() *CounterStore { return processCounters }

type countersFile struct {
	SignedCounters map[string]int64 `json:"signed_counters,omitempty"`
}

// Last returns the highest counter accepted for kind (0 if none).
func (c *CounterStore) Last(kind string) int64 {
	counterMu.Lock()
	defer counterMu.Unlock()
	m := readCounters()
	return m[kind]
}

// Accept records counter as the new high-water mark for kind when it is strictly greater.
func (c *CounterStore) Accept(kind string, counter int64) error {
	if counter <= 0 {
		return nil
	}
	counterMu.Lock()
	defer counterMu.Unlock()
	m := readCounters()
	if counter < m[kind] {
		return &ErrStaleCounter{Kind: kind, Got: counter, Accepted: m[kind]}
	}
	if counter == m[kind] {
		return nil
	}
	m[kind] = counter
	return writeCounters(m)
}

func readCounters() map[string]int64 {
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		return map[string]int64{}
	}
	var f countersFile
	if json.Unmarshal(raw, &f) != nil || f.SignedCounters == nil {
		return map[string]int64{}
	}
	out := make(map[string]int64, len(f.SignedCounters))
	for k, v := range f.SignedCounters {
		out[k] = v
	}
	return out
}

func writeCounters(m map[string]int64) error {
	return state.PatchKeys(map[string]any{"signed_counters": m})
}
