package network

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// DirectGatewayAddr is host:port from desired-state. Empty host or port is an error.
func DirectGatewayAddr(netpol domain.NetworkPolicy) (string, error) {
	host := strings.TrimSpace(netpol.GatewayHost)
	if host == "" || netpol.HTTPPort <= 0 {
		return "", fmt.Errorf("gateway_host and http_port required for direct proxy")
	}
	return net.JoinHostPort(host, strconv.Itoa(netpol.HTTPPort)), nil
}
