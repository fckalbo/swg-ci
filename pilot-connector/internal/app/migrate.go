package app

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
)

// MigrateControlPlane probes a new sidecar URL, then persists and swaps.
// On success, undo restores the previous URL and client if first-tick ack fails.
func (a *App) MigrateControlPlane(ctx context.Context, newURL string) (undo func() error, err error) {
	normalized, err := controlplane.ValidateRetargetURL(newURL)
	if err != nil {
		return nil, err
	}
	id, err := a.Store.Load(ctx)
	if err != nil {
		return nil, err
	}
	if controlplane.EqualBaseURL(normalized, id.Server) {
		return nil, nil
	}
	caPath := a.Cfg.CACertPath
	if caPath == "" {
		caPath = id.CACertPath
	}
	if env := os.Getenv("PILOT_CA_CERT"); env != "" {
		caPath = env
	}
	if caPath == "" {
		// Without the bundle CA file the probe would trust the system roots: any host with a
		// public certificate could take the control plane (F-002).
		return nil, fmt.Errorf("no CA file recorded for the control plane")
	}
	candidate, err := controlplane.New(normalized, caPath)
	if err != nil {
		return nil, err
	}
	candidate.OnDownloadProgress = a.onDownloadProgress
	if err := candidate.ProbeStatus(ctx, id.DeviceToken, id.DeviceID); err != nil {
		return nil, fmt.Errorf("probe: %w", err)
	}
	prevURL := id.Server
	prev := a.Clients.Live()
	if err := a.Store.SetServer(ctx, normalized); err != nil {
		return nil, fmt.Errorf("persist: %w", err)
	}
	a.Clients.Swap(candidate)
	log.Printf("swg-agent control-plane retarget %s -> %s", prevURL, normalized)
	undo = func() error {
		ctx := context.Background()
		if err := a.Store.SetServer(ctx, prevURL); err != nil {
			return err
		}
		a.Clients.Swap(prev)
		log.Printf("swg-agent control-plane revert %s -> %s", normalized, prevURL)
		// The restored client was built under a possibly different next-CA pin state (staged or
		// aborted in the same tick as the move). Realign roots with the pin before any use.
		return a.ensureLiveClientMatchesPin(ctx)
	}
	return undo, nil
}
