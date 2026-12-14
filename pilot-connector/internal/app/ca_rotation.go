package app

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"log"
	"os"
	"path/filepath"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

// CA rotation with a pinned agent (W2-PF15, CTO ruling 23): dual trust. The CA the appliance stages
// (desired-state trust.next_ca, signed by the pinned box key with kind swg-agent-trust-next-v1,
// W2-PF11) becomes the pin's next CA; :8443 trusts {pinned, next};
// the first successful report over a TLS handshake that verified a leaf of the next CA promotes
// it. Every step writes the pin with SavePin (key-preserving; token and device_token_enc kept).

// stageNextCA records caPEM (next_ca signature already checked by trust.Enforcer) as the next CA and
// rebuilds the live client so :8443 trusts it from now on.
func (a *App) stageNextCA(caPEM []byte) error {
	ctx := context.Background()
	p, err := a.Store.LoadPin(ctx)
	if err != nil {
		return err
	}
	sum, err := pin.CertSHA256(caPEM)
	if err != nil {
		return err
	}
	if p.NextCASHA256() == sum {
		return nil
	}
	replaced := p.NextCAPEM
	next, err := p.WithNextCA(caPEM)
	if err != nil {
		return err
	}
	if err := a.Store.SavePin(ctx, next); err != nil {
		return err
	}
	if replaced != "" && a.trust != nil {
		// A rotation staged over another one: the agent installed the CA it replaces.
		_ = a.trust.Remove([]byte(replaced))
	}
	log.Printf("swg-agent CA rotation: next CA %s staged (pinned CA %s stays until :8443 presents the next one)", sum, p.CASHA256)
	return a.rebuildClient(ctx)
}

// unstageNextCA drops a staged next CA: the box publishes the pinned CA again (rotation aborted).
func (a *App) unstageNextCA() error {
	ctx := context.Background()
	p, err := a.Store.LoadPin(ctx)
	if err != nil || p.NextCAPEM == "" {
		return err
	}
	dropped := p.NextCAPEM
	p.NextCAPEM = ""
	if err := a.Store.SavePin(ctx, p); err != nil {
		return err
	}
	_ = os.Remove(trust.NextCAPath())
	if a.trust != nil {
		_ = a.trust.Remove([]byte(dropped))
	}
	log.Printf("swg-agent CA rotation aborted by the appliance: next CA dropped, pinned CA %s kept", p.CASHA256)
	return a.rebuildClient(ctx)
}

// promoteNextCA makes the next CA the pinned CA once a report succeeded over a handshake that
// verified a leaf of it (nextSum). Order: the CA file, then ca_cert_path, then the pin, so that a
// stop between two steps still leaves the next CA trusted and the promotion is done again.
func (a *App) promoteNextCA(ctx context.Context, nextSum string) {
	p, err := a.Store.LoadPin(ctx)
	if err != nil || p.NextCAPEM == "" || p.NextCASHA256() != nextSum {
		return
	}
	id, err := a.Store.Load(ctx)
	if err != nil {
		log.Printf("swg-agent CA rotation: promotion postponed: %v", err)
		return
	}
	oldPath := a.Cfg.CACertPath
	if oldPath == "" {
		oldPath = id.CACertPath
	}
	oldPEM := certFromFile(oldPath, p.CASHA256) // read before the file is replaced
	newPath := filepath.Join(state.Dir(), "appliance-ca.crt")
	if err := state.WriteAtomic(newPath, []byte(p.NextCAPEM), 0o644); err != nil {
		log.Printf("swg-agent CA rotation: promotion postponed: %v", err)
		return
	}
	if err := state.SaveCACertPath(newPath); err != nil {
		log.Printf("swg-agent CA rotation: promotion postponed: %v", err)
		return
	}
	promoted, err := p.Promote()
	if err == nil {
		err = a.Store.SavePin(ctx, promoted)
	}
	if err != nil {
		log.Printf("swg-agent CA rotation: promotion postponed: %v", err)
		return
	}
	_ = os.Remove(trust.NextCAPath())
	if a.trust != nil {
		a.trust.CAPath = newPath
		// Only a CA the agent installed itself leaves the trust store; the bundle CA stays.
		if p.CAInstalledByAgent && oldPEM != nil {
			_ = a.trust.Remove(oldPEM)
		}
	}
	log.Printf("swg-agent CA rotation: :8443 verified under %s; it is now the pinned CA (was %s)", promoted.CASHA256, p.CASHA256)
	if err := a.rebuildClient(ctx); err != nil {
		log.Printf("swg-agent CA rotation: client rebuild: %v", err)
	}
}

// rebuildClient replaces the live control-plane client so its TLS roots follow the pin.
func (a *App) rebuildClient(ctx context.Context) error {
	id, err := a.Store.Load(ctx)
	if err != nil || id.Server == "" {
		return err
	}
	caPath := a.Cfg.CACertPath
	if caPath == "" {
		caPath = id.CACertPath
	}
	c, err := controlplane.New(id.Server, caPath)
	if err != nil {
		return err
	}
	c.OnDownloadProgress = a.onDownloadProgress
	if prev := a.Clients.Swap(c); prev != nil {
		transport.ForgetClient(prev.HTTP)
	}
	return nil
}

// ensureLiveClientMatchesPin rebuilds the live control-plane client whenever its configured next
// CA does not match the pin (W2-PF15). A migrate first-tick revert restores a previous client
// object; that client may predate a same-tick stage or still trust an aborted next CA. Call this
// before the live client is used again.
func (a *App) ensureLiveClientMatchesPin(ctx context.Context) error {
	live := a.Clients.Live()
	if live == nil || live.HTTP == nil {
		return nil
	}
	want := ""
	if p, err := a.Store.LoadPin(ctx); err == nil {
		want = p.NextCASHA256()
	}
	if transport.ConfiguredNextCA(live.HTTP) == want {
		return nil
	}
	return a.rebuildClient(ctx)
}

// certFromFile returns, as PEM, the certificate of path whose SHA-256 is sum; nil when absent.
func certFromFile(path, sum string) []byte {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if s := sha256.Sum256(cert.Raw); hex.EncodeToString(s[:]) == sum {
			return pem.EncodeToMemory(block)
		}
	}
}
