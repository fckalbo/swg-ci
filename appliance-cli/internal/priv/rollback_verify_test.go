package priv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestParseNetworkSnapshotRejectsNetplanYAML(t *testing.T) {
	yaml := []byte("network:\n  version: 2\n")
	if _, _, err := ParseNetworkSnapshotBlob(yaml); err == nil {
		t.Fatal("netplan yaml must not parse as network snapshot")
	}
}

func TestVerifyApplyRollbackAbsentNetplanAndTypedNetwork(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)

	for _, p := range []string{"/etc/hostname", "/etc/timezone"} {
		if err := os.MkdirAll(filepath.Dir(PathInRoot(p)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(PathInRoot("/etc/hostname"), []byte("amastan-d11-applied\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(PathInRoot("/etc/timezone"), []byte("Africa/Algiers\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	netplan := "/etc/netplan/99-amastan.yaml"
	if err := os.MkdirAll(filepath.Dir(PathInRoot(netplan)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(PathInRoot(netplan)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	netBlob, err := json.Marshal(NetworkSnapshot{
		Addrs:  json.RawMessage(`[]`),
		Routes: json.RawMessage(`[]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := SnapshotLiveBlob(SnapKindNetwork, netBlob); err != nil {
		t.Fatal(err)
	}
	if err := SnapshotMissing(netplan); err != nil {
		t.Fatal(err)
	}
	if err := SnapshotLive(SnapKindHostname, "amastan-d11-applied"); err != nil {
		t.Fatal(err)
	}
	if err := SnapshotLive(SnapKindTimezone, "Africa/Algiers"); err != nil {
		t.Fatal(err)
	}

	entries, err := ManifestEntriesNewestFirst()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyApplyRollback(entries); err != nil {
		t.Fatalf("verify: %v", err)
	}
}
