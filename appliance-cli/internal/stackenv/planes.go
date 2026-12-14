package stackenv

import (
	"fmt"
	"net"
	"strings"
)

// HostFromCIDR returns the host IPv4 from a CIDR or plain address.
func HostFromCIDR(cidr string) (string, error) {
	s := strings.TrimSpace(cidr)
	if s == "" {
		return "", fmt.Errorf("address required")
	}
	if strings.Contains(s, "/") {
		ip, _, err := net.ParseCIDR(s)
		if err != nil {
			return "", err
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), nil
		}
		return "", fmt.Errorf("IPv4 required")
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("IPv4 required")
	}
	if ip.IsUnspecified() || ip.IsLoopback() {
		return "", fmt.Errorf("refusing unspecified or loopback plane IP")
	}
	return ip.To4().String(), nil
}

// ValidatePlanes ensures mgmt and data IPs are distinct roles and not 0.0.0.0.
func ValidatePlanes(mgmt, data string) error {
	if mgmt == "" || data == "" {
		return fmt.Errorf("SWG_MGMT_IP and SWG_DATA_IP are required")
	}
	if mgmt == "0.0.0.0" || data == "0.0.0.0" {
		return fmt.Errorf("plane IPs must not be 0.0.0.0")
	}
	if mgmt == data {
		return fmt.Errorf("SWG_MGMT_IP and SWG_DATA_IP must differ when both set")
	}
	return nil
}
