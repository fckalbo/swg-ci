package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// BinPing is the absolute ping path (Ubuntu 24.04).
const BinPing = "/usr/bin/ping"

// ResolvePingBin allows a fake ping in tests.
func ResolvePingBin() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_PING_BIN"); ok && p != "" {
		return p
	}
	return BinPing
}

// TCPErrReachable reports whether a dial error still proves L3 reachability (refused).
func TCPErrReachable(err error) bool {
	if err == nil {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if sys, ok := opErr.Err.(*os.SyscallError); ok {
			if errors.Is(sys.Err, syscall.ECONNREFUSED) {
				return true
			}
		}
	}
	if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
		return true
	}
	return false
}

type neighbourVerdict int

const (
	neighbourDown neighbourVerdict = iota
	neighbourResolved
)

// ProbeGatewayReachable checks the default gateway using the new interface config.
func ProbeGatewayReachable(gw, nic, dnsFallback string) error {
	_, err := probeGateway(gw, nic, dnsFallback)
	return err
}

// ProbeGatewayAuditLine runs the gateway probe and returns an audit detail line.
func ProbeGatewayAuditLine(gw, nic, dnsFallback string) (string, error) {
	return probeGateway(gw, nic, dnsFallback)
}

func probeGateway(gw, nic, dnsFallback string) (string, error) {
	if LiveRoot() != "/" {
		if net.ParseIP(gw) == nil {
			return "", errors.New("not an ip")
		}
		return fmt.Sprintf("probe gateway=%s method=skipped ok", gw), nil
	}
	nic = strings.TrimSpace(nic)
	if nic == "" {
		return "", errors.New("gateway probe: missing interface")
	}
	cmd := Command(ResolvePingBin(), "-c", "2", "-W", "2", "-I", nic, gw)
	if err := cmd.Run(); err == nil {
		return fmt.Sprintf("probe gateway=%s method=ping ok", gw), nil
	}
	state := gatewayNeighbourState(gw, nic)
	switch gatewayNeighbourVerdict(gw, nic) {
	case neighbourDown:
		err := fmt.Errorf("%s unreachable (no neighbour on %s)", gw, nic)
		return fmt.Sprintf("probe gateway=%s method=neighbour state=%s err=down", gw, state), err
	case neighbourResolved:
		if tcpReachableFromNIC(nic, gw, "22", "80") {
			return fmt.Sprintf("probe gateway=%s method=neighbour state=%s method2=tcp ok", gw, state), nil
		}
		dnsFallback = strings.TrimSpace(dnsFallback)
		if dnsFallback != "" {
			if tcpReachableViaGateway(gw, nic, dnsFallback, "53") {
				return fmt.Sprintf("probe gateway=%s method=neighbour state=%s method2=dns-tcp ok", gw, state), nil
			}
		}
		err := fmt.Errorf("%s unreachable (icmp filtered, no tcp path via gateway)", gw)
		return fmt.Sprintf("probe gateway=%s method=neighbour state=%s err=no_path", gw, state), err
	default:
		err := fmt.Errorf("%s unreachable (neighbour state unknown)", gw)
		return fmt.Sprintf("probe gateway=%s method=neighbour state=%s err=unknown", gw, state), err
	}
}

// ProbeManagementReachable checks the management address is assigned and the host answers locally.
func ProbeManagementReachable(mgmtIP, nic string) error {
	_, err := probeManagement(mgmtIP, nic)
	return err
}

// ProbeManagementAuditLine runs the management probe and returns an audit detail line.
func ProbeManagementAuditLine(mgmtIP, nic string) (string, error) {
	return probeManagement(mgmtIP, nic)
}

func probeManagement(mgmtIP, nic string) (string, error) {
	if LiveRoot() != "/" {
		if net.ParseIP(mgmtIP) == nil {
			return "", errors.New("not an ip")
		}
		return fmt.Sprintf("probe mgmt=%s method=skipped ok", mgmtIP), nil
	}
	if nic != "" {
		if !addressOnInterface(nic, mgmtIP) {
			err := fmt.Errorf("management %s not configured on %s", mgmtIP, nic)
			return fmt.Sprintf("probe mgmt=%s method=addr err=missing", mgmtIP), err
		}
	}
	if tcpReachableFromNIC(nic, mgmtIP, "22", "80") {
		return fmt.Sprintf("probe mgmt=%s method=local-tcp ok", mgmtIP), nil
	}
	err := fmt.Errorf("management %s not answering on-box", mgmtIP)
	return fmt.Sprintf("probe mgmt=%s method=local-tcp err=down", mgmtIP), err
}

func gatewayNeighbourState(ip, nic string) string {
	out, err := Command(ResolveIPBin(), "neigh", "show", ip, "dev", nic).Output()
	if err != nil {
		return "ERROR"
	}
	line := strings.TrimSpace(string(out))
	if line == "" {
		return "MISSING"
	}
	fields := strings.Fields(line)
	if len(fields) > 0 {
		last := strings.ToUpper(fields[len(fields)-1])
		switch last {
		case "REACHABLE", "STALE", "DELAY", "PERMANENT", "FAILED", "INCOMPLETE":
			return last
		}
	}
	lower := strings.ToLower(line)
	for _, s := range []string{"reachable", "stale", "delay", "permanent", "failed", "incomplete"} {
		if strings.Contains(lower, s) {
			return strings.ToUpper(s)
		}
	}
	return "UNKNOWN"
}

func gatewayNeighbourVerdict(ip, nic string) neighbourVerdict {
	switch gatewayNeighbourState(ip, nic) {
	case "REACHABLE", "STALE", "DELAY", "PERMANENT":
		return neighbourResolved
	default:
		return neighbourDown
	}
}

func tcpReachableFromNIC(nic, host string, ports ...string) bool {
	src, err := primaryIPv4OnNIC(nic)
	if err != nil {
		return false
	}
	for _, port := range ports {
		err := tcpDialFrom(src, host, port)
		if err == nil || TCPErrReachable(err) {
			return true
		}
	}
	return false
}

func tcpReachableViaGateway(gw, nic, dest, port string) bool {
	src, err := primaryIPv4OnNIC(nic)
	if err != nil {
		return false
	}
	prefix := dest + "/32"
	if err := Command(ResolveIPBin(), "route", "add", prefix, "via", gw, "dev", nic).Run(); err == nil {
		defer func() {
			_ = Command(ResolveIPBin(), "route", "del", prefix, "via", gw, "dev", nic).Run()
		}()
	}
	if !routeGetUsesGateway(dest, gw, nic) {
		return false
	}
	err = tcpDialFrom(src, dest, port)
	return err == nil || TCPErrReachable(err)
}

func routeGetUsesGateway(dest, gw, nic string) bool {
	out, err := Command(ResolveIPBin(), "route", "get", dest, "oif", nic).Output()
	if err != nil {
		return false
	}
	s := string(out)
	return strings.Contains(s, "via "+gw) && strings.Contains(s, "dev "+nic)
}

func tcpDialFrom(src net.IP, host, port string) error {
	d := net.Dialer{
		Timeout: 3 * time.Second,
		LocalAddr: &net.TCPAddr{
			IP: src,
		},
	}
	conn, err := d.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func primaryIPv4OnNIC(nic string) (net.IP, error) {
	out, err := Command(ResolveIPBin(), "-j", "addr", "show", "dev", nic).Output()
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if json.Unmarshal(out, &rows) != nil {
		return nil, errors.New("addr json")
	}
	for _, row := range rows {
		addrInfo, _ := row["addr_info"].([]any)
		for _, ai := range addrInfo {
			m, _ := ai.(map[string]any)
			family, _ := m["family"].(string)
			if family != "inet" {
				continue
			}
			local, _ := m["local"].(string)
			ip := net.ParseIP(local)
			if ip != nil && ip.To4() != nil {
				return ip, nil
			}
		}
	}
	return nil, fmt.Errorf("no ipv4 on %s", nic)
}

func addressOnInterface(nic, ip string) bool {
	out, err := Command(ResolveIPBin(), "-j", "addr", "show", "dev", nic).Output()
	if err != nil {
		return false
	}
	var rows []map[string]any
	if json.Unmarshal(out, &rows) != nil {
		return false
	}
	for _, row := range rows {
		addrInfo, _ := row["addr_info"].([]any)
		for _, ai := range addrInfo {
			m, _ := ai.(map[string]any)
			local, _ := m["local"].(string)
			if local == ip {
				return true
			}
		}
	}
	return false
}
