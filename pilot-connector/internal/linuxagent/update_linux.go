//go:build linux

package linuxagent

import (
	"context"
	"log"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/app"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/software"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// W7-LINUX L6 (parity rows 14 and 17): the service installs catalogue items as .deb packages
// (software.DebEnforcer instead of the shared MSI enforcer) and updates itself from the signed
// amastan-agent row, over the pinned control plane only.

// wireSoftware puts the .deb enforcer in the reconciler and the self-update codes in the ack.
func wireSoftware(a *app.App) *software.DebEnforcer {
	if a == nil || a.Reconciler == nil {
		return nil
	}
	live := func() *controlplane.Client {
		if a.Clients == nil {
			return nil
		}
		return a.Clients.Live()
	}
	loadPin := func() (pin.Pin, error) { return a.Store.LoadPin(context.Background()) }
	deb := software.NewDebEnforcer(live, loadPin)
	deb.OnProgress = a.SoftwareProgress()
	a.Reconciler.Software = deb
	channelExtraCodes = deb.SelfUpdateCodes
	return deb
}

// selfUpdateLoop looks at the last admitted desired state once per reconcile interval.
func selfUpdateLoop(ctx context.Context, a *app.App, deb *software.DebEnforcer, every time.Duration) {
	if every <= 0 {
		every = time.Minute
	}
	token := func(ctx context.Context) (string, error) {
		id, err := a.Store.Load(ctx)
		return id.DeviceToken, err
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			deb.SelfUpdateTick(ctx, a.Reconciler.LastDesired(), token)
		}
	}
}

func settlePendingUpdate(deb *software.DebEnforcer) {
	if rec := deb.CheckPendingUpdate(); rec.Phase != "" {
		log.Printf("swg-agent agent update record: %s (%s -> %s) %s", rec.Phase, rec.From, rec.To, rec.Detail)
	}
}
