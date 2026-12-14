package priv

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func enableProbeTestOverrides(t *testing.T) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
}

type fakeIPOpts struct {
	neighLine string
	routeGet  string
	addrJSON  string
}

func writeFakeIPScript(t *testing.T, root string, opts fakeIPOpts) string {
	t.Helper()
	script := filepath.Join(root, "fake-ip.sh")
	routeGet := opts.routeGet
	if routeGet == "" {
		routeGet = "198.51.100.53 via 192.168.122.1 dev enp1s0 src 192.168.122.39 uid 0\n"
	}
	addrJSON := opts.addrJSON
	if addrJSON == "" {
		addrJSON = `[{"ifname":"enp1s0","addr_info":[{"family":"inet","local":"192.168.122.39","prefixlen":24}]}]`
	}
	body := fmt.Sprintf(`#!/bin/sh
case "$1" in
neigh)
  echo "%s"
  ;;
route)
  case "$2" in
  add|del) exit 0 ;;
  get) printf '%%s' "%s" ;;
  *) exit 1 ;;
  esac ;;
-j)
  if [ "$2" = "addr" ] && [ "$3" = "show" ] && [ "$4" = "dev" ]; then
    echo '%s'
    exit 0
  fi
  exec %s "$@"
  ;;
*)
  exec %s "$@"
  ;;
esac
`, opts.neighLine, routeGet, addrJSON, BinIP, BinIP)
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

func writePingScript(t *testing.T, root string, exitCode int) string {
	t.Helper()
	ping := filepath.Join(root, "ping.sh")
	code := []byte("#!/bin/sh\nexit 1\n")
	if exitCode == 0 {
		code = []byte("#!/bin/sh\nexit 0\n")
	}
	if err := os.WriteFile(ping, code, 0o755); err != nil {
		t.Fatal(err)
	}
	return ping
}

func TestTCPErrReachableRefused(t *testing.T) {
	err := &net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
	if !TCPErrReachable(err) {
		t.Fatal("ECONNREFUSED should be reachable")
	}
	if TCPErrReachable(errors.New("i/o timeout")) {
		t.Fatal("timeout is not reachable")
	}
}

func TestGatewayNeighbourVerdictFailed(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{
		neighLine: `192.168.122.254 dev enp1s0 FAILED`,
	}))
	if v := gatewayNeighbourVerdict("192.168.122.254", "enp1s0"); v != neighbourDown {
		t.Fatalf("got %v", v)
	}
}

func TestGatewayNeighbourVerdictIncomplete(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{
		neighLine: `192.168.122.254 dev enp1s0  INCOMPLETE`,
	}))
	if v := gatewayNeighbourVerdict("192.168.122.254", "enp1s0"); v != neighbourDown {
		t.Fatalf("got %v", v)
	}
}

func TestGatewayNeighbourVerdictMissing(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{neighLine: ""}))
	if v := gatewayNeighbourVerdict("192.168.122.254", "enp1s0"); v != neighbourDown {
		t.Fatalf("got %v", v)
	}
}

func TestGatewayNeighbourVerdictReachable(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{
		neighLine: `192.168.122.1 lladdr 52:54:00:12:34:56 REACHABLE`,
	}))
	if v := gatewayNeighbourVerdict("192.168.122.1", "enp1s0"); v != neighbourResolved {
		t.Fatalf("got %v", v)
	}
}

func TestProbeGatewayICMPOk(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_PING_BIN", writePingScript(t, root, 0))
	if err := ProbeGatewayReachable("192.0.2.1", "enp1s0", ""); err != nil {
		t.Fatal(err)
	}
}

func TestProbeGatewayNeighFailedRejectsDespiteReachableDNS(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_PING_BIN", writePingScript(t, root, 1))
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{
		neighLine: `192.168.122.254 dev enp1s0 FAILED`,
		routeGet:  "1.1.1.1 via 192.168.122.1 dev enp1s0 src 192.168.122.82 uid 0\n",
	}))
	// Working DNS on the host must not matter when the gateway neighbour is FAILED.
	if err := ProbeGatewayReachable("192.168.122.254", "enp1s0", "1.1.1.1"); err == nil {
		t.Fatal("bad gateway must not pass when neighbour is FAILED")
	}
}

func TestProbeGatewayICMPFilteredUsesForcedRouteFallback(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_PING_BIN", writePingScript(t, root, 1))
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{
		neighLine: `127.0.0.1 lladdr 00:00:00:00:00:00 REACHABLE`,
		addrJSON:  `[{"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]}]`,
		routeGet:  "127.0.0.1 via 127.0.0.1 dev lo src 127.0.0.1 uid 0\n",
	}))
	// j addr branch only matched enp1s0; patch fake script via lo nic + JSON above.
	if err := ProbeGatewayReachable("127.0.0.1", "lo", "127.0.0.1"); err != nil {
		t.Fatalf("reachable neighbour + tcp via gw: %v", err)
	}
}

func TestProbeGatewayICMPBlockedTCPRefusedReachable(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_PING_BIN", writePingScript(t, root, 1))
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{
		neighLine: `127.0.0.1 lladdr 00:00:00:00:00:00 REACHABLE`,
		addrJSON:  `[{"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]}]`,
	}))
	if err := ProbeGatewayReachable("127.0.0.1", "lo", ""); err != nil {
		t.Fatalf("refused should count as reachable: %v", err)
	}
}

func TestProbeGatewayNoPathDown(t *testing.T) {
	enableProbeTestOverrides(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_PING_BIN", writePingScript(t, root, 1))
	t.Setenv("AMASTAN_IP_BIN", writeFakeIPScript(t, root, fakeIPOpts{
		neighLine: `192.0.2.254 dev lo FAILED`,
	}))
	if err := ProbeGatewayReachable("192.0.2.254", "enp1s0", "1.1.1.1"); err == nil {
		t.Fatal("expected unreachable")
	}
}

func TestEnsureFileAbsentIdempotent(t *testing.T) {
	root := t.TempDir()
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	path := "/etc/netplan/99-amastan.yaml"
	if err := EnsureFileAbsent(path); err != nil {
		t.Fatal(err)
	}
	if err := EnsureFileAbsent(path); err != nil {
		t.Fatal("second absent should succeed")
	}
}
