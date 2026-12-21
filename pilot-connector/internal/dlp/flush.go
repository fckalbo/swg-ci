package dlp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

// FlushSpool uploads the spool (chunked ≤100) and, on full success, removes only the records it
// sent: records appended meanwhile stay for the next flush (AG-02). One flush at a time on the
// PC (LockFlush): ErrFlushBusy when the service or another CLI is flushing.
func FlushSpool(apiBase, deviceToken string) (int, error) {
	unlock, err := LockFlush()
	if err != nil {
		return 0, err
	}
	defer unlock()
	snap, err := SnapshotSpool(deviceToken)
	if err != nil {
		return 0, err
	}
	events := snap.Events
	if len(events) == 0 {
		return 0, nil
	}
	client, err := transport.NewHTTPClient("", 30*time.Second)
	if err != nil {
		return 0, err
	}
	base := transport.TrimBase(apiBase)
	accepted := 0
	const maxBatch = 100
	for i := 0; i < len(events); i += maxBatch {
		end := i + maxBatch
		if end > len(events) {
			end = len(events)
		}
		body, err := json.Marshal(Batch{Events: events[i:end]})
		if err != nil {
			return accepted, err
		}
		req, err := http.NewRequest(http.MethodPost, base+"/pilot/dlp/events", bytes.NewReader(body))
		if err != nil {
			return accepted, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+deviceToken)
		resp, err := client.Do(req)
		if err != nil {
			return accepted, err
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return accepted, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
		}
		var out struct {
			Accepted int `json:"accepted"`
		}
		_ = json.Unmarshal(raw, &out)
		accepted += out.Accepted
	}
	if err := CommitSpool(snap); err != nil {
		return accepted, err
	}
	return accepted, nil
}

// FlushFromState loads enrolled state and flushes.
func FlushFromState() (int, error) {
	st, err := state.Load()
	if err != nil {
		return 0, err
	}
	token := identity.CurrentDeviceToken()
	if token == "" || st.Server == "" {
		return 0, fmt.Errorf("not enrolled")
	}
	return FlushSpool(st.Server, token)
}
