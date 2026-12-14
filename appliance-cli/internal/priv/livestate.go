package priv

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ReadLiveHostname returns the static hostname from hostnamectl.
func ReadLiveHostname() (string, error) {
	if LiveRoot() != "/" {
		b, err := os.ReadFile(PathInRoot("/etc/hostname"))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	cmd := Command(BinHostnamectl, "hostname")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ReadLiveTimezone returns timedatectl timezone.
func ReadLiveTimezone() (string, error) {
	if LiveRoot() != "/" {
		b, err := os.ReadFile(PathInRoot("/etc/timezone"))
		if err != nil {
			return "UTC", nil
		}
		return strings.TrimSpace(string(b)), nil
	}
	cmd := Command(BinTimedatectl, "show", "-p", "Timezone", "--value")
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// NetworkSnapshot is ip addr + route JSON captured before netplan changes.
type NetworkSnapshot struct {
	Addrs  json.RawMessage `json:"addrs"`
	Routes json.RawMessage `json:"routes"`
}

// ParseNetworkSnapshotBlob decodes a snapshot blob (current or legacy json-in-string).
func ParseNetworkSnapshotBlob(b []byte) (addrs, routes json.RawMessage, err error) {
	b = bytesTrimSpace(b)
	if len(b) == 0 {
		return nil, nil, errors.New("network snapshot: empty")
	}
	var cur NetworkSnapshot
	if json.Unmarshal(b, &cur) == nil && (jsonValidArray(cur.Addrs) || jsonValidArray(cur.Routes)) {
		return cur.Addrs, cur.Routes, nil
	}
	var legacy struct {
		Addr  string `json:"addr"`
		Route string `json:"route"`
	}
	if json.Unmarshal(b, &legacy) == nil {
		if legacy.Addr != "" || legacy.Route != "" {
			return json.RawMessage(legacy.Addr), json.RawMessage(legacy.Route), nil
		}
	}
	if len(b) > 0 && b[0] == '[' {
		return json.RawMessage(b), json.RawMessage("[]"), nil
	}
	return nil, nil, fmt.Errorf("network snapshot: invalid json")
}

func jsonValidArray(raw json.RawMessage) bool {
	raw = bytesTrimSpace(raw)
	return len(raw) > 0 && raw[0] == '['
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

// CaptureNetworkSnapshot records runtime addresses and routes.
func CaptureNetworkSnapshot() ([]byte, error) {
	if LiveRoot() != "/" {
		return json.Marshal(NetworkSnapshot{Addrs: json.RawMessage("[]"), Routes: json.RawMessage("[]")})
	}
	addr, err := Command(BinIP, "-j", "addr").Output()
	if err != nil {
		return nil, fmt.Errorf("ip addr: %w", err)
	}
	if !jsonValidArray(addr) {
		return nil, errors.New("ip addr: not a json array")
	}
	route, err := Command(BinIP, "-j", "route").Output()
	if err != nil {
		return nil, fmt.Errorf("ip route: %w", err)
	}
	if !jsonValidArray(route) {
		return nil, errors.New("ip route: not a json array")
	}
	snap := NetworkSnapshot{Addrs: json.RawMessage(addr), Routes: json.RawMessage(route)}
	return json.Marshal(snap)
}
