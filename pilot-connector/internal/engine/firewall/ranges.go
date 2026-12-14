package firewall

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
)

// Windows Firewall evaluates an explicit block before an explicit allow, so "allow the appliance,
// block port 80 everywhere" would also block the appliance. Block rules therefore target every
// address range EXCEPT the allowed IPs (and loopback), computed here.

const ipv6AllButLoopback = "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"

// ipv4ExceptRanges returns a netsh remoteip list covering all IPv4 except loopback and keep.
// Every keep entry must be an IPv4 literal (netsh does not resolve host names).
func ipv4ExceptRanges(keep []string) (string, error) {
	type span struct{ lo, hi uint32 }
	holes := []span{{0x7F000000, 0x7FFFFFFF}} // 127.0.0.0/8 — local services stay reachable
	for _, k := range keep {
		ip := net.ParseIP(strings.TrimSpace(k))
		if ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("firewall: %q is not an IPv4 address", k)
		}
		v := binary.BigEndian.Uint32(ip.To4())
		holes = append(holes, span{v, v})
	}
	sort.Slice(holes, func(i, j int) bool { return holes[i].lo < holes[j].lo })
	var parts []string
	next := uint64(0)
	for _, h := range holes {
		if uint64(h.lo) > next {
			parts = append(parts, ipRange(uint32(next), h.lo-1))
		}
		if uint64(h.hi)+1 > next {
			next = uint64(h.hi) + 1
		}
	}
	if next <= 0xFFFFFFFF {
		parts = append(parts, ipRange(uint32(next), 0xFFFFFFFF))
	}
	return strings.Join(parts, ","), nil
}

func ipRange(lo, hi uint32) string {
	if lo == hi {
		return u32ToIP(lo)
	}
	return u32ToIP(lo) + "-" + u32ToIP(hi)
}

func u32ToIP(v uint32) string {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return net.IP(b).String()
}
