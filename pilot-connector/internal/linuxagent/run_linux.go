//go:build linux

package linuxagent

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/app"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// cmdRun is the service (amastan-agent.service, ExecStart). The shared app runs as on Windows;
// what is Linux here: files are created owner-only, the state directory must be the agent's own
// 0700 directory, the ack/heartbeat carry the codes of the channels Linux does not do (or not
// here), the session helpers are served on the socket (L4: NSS order and report, RBI open, session
// codes), and the DLP print channel and the session's DLP socket types are the service's (L5).
// What happens on a PC that is not enrolled is the shared RunService's behaviour (W6 owns it);
// the unit's Restart= backoff is the Linux part.
func cmdRun(stderr io.Writer) int {
	syscall.Umask(0o077)
	if err := state.EnsurePrivateDir(state.Dir()); err != nil {
		fmt.Fprintln(stderr, "ERROR:", err)
		return 1
	}
	sessions.register()      // the session helper's types, before app.New builds the socket server
	registerDLPSocketTypes() // before the socket server is built
	a, err := app.New(config.Load())
	if err != nil {
		fmt.Fprintln(stderr, "ERROR:", err)
		return 1
	}
	sessions.attach(a.IPC)
	if a.Reconciler != nil {
		a.Reconciler.Clients = withChannelStatus(a.Reconciler.Clients, a.Reconciler.LastDesired)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if a.DLP != nil && a.Reconciler != nil {
		setDLPIngest(a.DLP.IngestSessionEvent)
		startPrintChannel(ctx, a.DLP.IngestSessionEvent, a.Reconciler.LastDesired)
	}
	// L6: .deb catalogue and self-update (settle the update a previous run started first).
	if deb := wireSoftware(a); deb != nil {
		settlePendingUpdate(deb)
		go selfUpdateLoop(ctx, a, deb, a.Cfg.ReconcileEvery)
	}
	if err := a.RunService(ctx); err != nil {
		fmt.Fprintln(stderr, "ERROR:", err)
		return 1
	}
	return 0
}
