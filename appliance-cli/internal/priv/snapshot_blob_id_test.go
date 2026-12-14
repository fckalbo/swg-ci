package priv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestSnapshotBlobIDsUniqueOnUpsert(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)

	netBlob, err := json.Marshal(NetworkSnapshot{
		Addrs:  json.RawMessage(`[{"ifname":"enp1s0","addr_info":[{"family":"inet","local":"192.168.122.39","prefixlen":24}]}]`),
		Routes: json.RawMessage(`[{"dst":"default","gateway":"192.168.122.1","dev":"enp1s0"}]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := SnapshotLiveBlob(SnapKindNetwork, netBlob); err != nil {
		t.Fatal(err)
	}

	logical := "/etc/netplan/99-amastan.yaml"
	target := PathInRoot(logical)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	yaml := []byte("network:\n  version: 2\n  ethernets:\n    enp1s0:\n      addresses: [192.168.122.39/24]\n")
	if err := os.WriteFile(target, yaml, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SnapshotFileManifested(logical); err != nil {
		t.Fatal(err)
	}

	entries, err := ManifestEntriesNewestFirst()
	if err != nil {
		t.Fatal(err)
	}
	var netFile, planFile string
	for _, e := range entries {
		if e.Kind == SnapKindNetwork {
			netFile = e.File
		}
		if e.Kind == SnapKindFile && e.Path == logical {
			planFile = e.File
		}
	}
	if netFile == "" || planFile == "" {
		t.Fatalf("entries: %+v", entries)
	}
	if netFile == planFile {
		t.Fatalf("network and netplan must not share blob id: %s", netFile)
	}
	netBytes, _ := ReadManifestBlob(netFile)
	if strings.HasPrefix(string(netBytes), "network:") {
		t.Fatalf("network blob looks like netplan yaml: %q", netBytes[:20])
	}
	if _, _, err := ParseNetworkSnapshotBlob(netBytes); err != nil {
		t.Fatalf("network blob parse: %v", err)
	}
	planBytes, _ := ReadManifestBlob(planFile)
	if string(planBytes) != string(yaml) {
		t.Fatal("netplan blob mismatch")
	}
}
