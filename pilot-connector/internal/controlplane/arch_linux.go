//go:build linux

package controlplane

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// AckDesiredStateWithArch is AckDesiredState plus "arch" (the PC's GOARCH). W7-LINUX L7 round 2:
// the appliance offers the Linux agent's own update for that architecture only, and nothing to a
// PC that has not said it. Linux-only so the Windows ack (and binaries) stay as they are.
func (c *Client) AckDesiredStateWithArch(ctx context.Context, deviceToken string, summary domain.TelemetrySummary, arch string) error {
	raw, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	body["arch"] = arch
	raw, err = json.Marshal(body)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPost, "/pilot/desired-state/ack", raw, deviceToken, nil)
}
