package main

import (
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func liveApplyRollback() error {
	entries, err := priv.ManifestEntriesNewestFirst()
	if err != nil {
		return err
	}
	for _, ent := range entries {
		restoreEntryBestEffort(ent)
	}
	return priv.VerifyApplyRollback(entries)
}

func restoreEntryBestEffort(ent priv.ManifestEntry) {
	switch ent.Kind {
	case priv.SnapKindFile:
		if !priv.WritableSnapshotPath(ent.Path) {
			return
		}
		_ = priv.RestoreSnapshotManifested(ent.Path)
		if ent.Path == priv.ChronySourcesPath && priv.LiveRoot() == "/" {
			_ = reloadChrony()
		}
	case priv.SnapKindHostname:
		_ = priv.Command(priv.BinHostnamectl, "set-hostname", "--static", ent.Value).Run()
	case priv.SnapKindTimezone:
		_ = priv.Command(priv.BinTimedatectl, "set-timezone", ent.Value).Run()
	case priv.SnapKindNetwork:
		var networkBefore []byte
		if ent.File != "" {
			networkBefore, _ = priv.ReadManifestBlob(ent.File)
		}
		_ = priv.RestoreSnapshotManifested("/etc/netplan/99-amastan.yaml")
		if shouldRunNetplanCLI() {
			_ = priv.Command(priv.ResolveNetplanBin(), "apply").Run()
		}
		_ = priv.ReconcileNetworkExtras(networkBefore)
	}
}
