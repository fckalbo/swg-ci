//go:build linux

package linuxagent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/software"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// socketPath is the service's socket (tests point it elsewhere).
var socketPath = ipc.DefaultSocketPath

func cmdStatus(stdout, stderr io.Writer) int {
	id, err := identity.NewStore().Load(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read the state in %s (%v); run it as root\n", state.Dir(), err)
		return 1
	}
	if id.DeviceID == "" {
		fmt.Fprintln(stdout, "enrolled: no (not enrolled: sudo amastan-agent enroll --server http://<data address>:8010 --code-file FILE)")
	} else {
		fmt.Fprintf(stdout, "enrolled: yes\ndevice_id: %s\nserver: %s\n", id.DeviceID, id.Server)
		fmt.Fprintf(stdout, "token protected by: %s\n", identity.LinuxProtector())
	}
	fmt.Fprintf(stdout, "service: %s\n", serviceHealth(socketPath))
	if rec, ok := software.LoadUpdateRecord(); ok {
		fmt.Fprintf(stdout, "agent update: %s (%s -> %s): %s\n", rec.Phase, rec.From, rec.To, rec.Detail)
	}
	return 0
}

func serviceHealth(path string) string {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		return "not reachable (no socket at " + path + "; systemctl status amastan-agent)"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := ipc.Dial(ctx, path)
	if err != nil {
		return "not reachable (" + err.Error() + ")"
	}
	defer c.Close()
	got := make(chan ipc.Message, 1)
	c.OnNotify = func(m ipc.Message) {
		if m.Type == ipc.TypeHealth || m.Type == ipc.TypeError {
			select {
			case got <- m:
			default:
			}
		}
	}
	if err := c.GetHealth(); err != nil {
		return "not reachable (" + err.Error() + ")"
	}
	select {
	case m := <-got:
		if m.Type == ipc.TypeError {
			return "refused this user (" + string(m.Body) + ")"
		}
		var h ipc.HealthBody
		_ = json.Unmarshal(m.Body, &h)
		return fmt.Sprintf("running, overall=%s, last heartbeat %s", h.Overall, h.LastHeartbeat)
	case <-ctx.Done():
		return "no answer within 3 s"
	}
}
