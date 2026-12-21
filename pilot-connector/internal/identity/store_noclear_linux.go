//go:build linux

package identity

import (
	"encoding/json"
	"fmt"
	"sync/atomic"
)

// W7-LINUX R2: the shared Store.Save writes the device token in clear when the protector fails
// (store.go, "Fall back to plaintext if DPAPI unavailable"; kept for Windows this round and
// reported as a finding). On Linux the clear form is refused where state.json is serialised: a
// fileShape that carries a clear device token does not marshal, so Save, and the clear-token
// migration in Load, return this error and write nothing. Not built for Windows.

// lastProtectFailure is why the Linux protector last failed ("" after a success), for the refusal.
var lastProtectFailure atomic.Value // string

// MarshalJSON refuses a clear device token; anything else marshals as the plain struct.
func (f fileShape) MarshalJSON() ([]byte, error) {
	if f.DeviceToken != "" {
		why, _ := lastProtectFailure.Load().(string)
		if why == "" {
			why = "no protector"
		}
		return nil, fmt.Errorf("device token not saved: it could not be protected at rest (%s), and the Linux agent never writes it in clear", why)
	}
	type shape fileShape // same fields and tags, no MarshalJSON
	return json.Marshal(shape(f))
}
