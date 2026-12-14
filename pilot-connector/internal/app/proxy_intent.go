package app

import (
	"net"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

func proxyApplyFromDesired(ds domain.DesiredState) ipc.ProxyApplyBody {
	mode := strings.ToLower(strings.TrimSpace(ds.Network.ProxyMode))
	// Frozen baseline: never emit pac/system — coerce leftovers to direct when gateway present.
	if mode == "pac" || mode == "system" {
		if strings.TrimSpace(ds.Network.GatewayHost) != "" {
			mode = "direct"
		} else {
			mode = "none"
		}
	}
	body := ipc.ProxyApplyBody{ProxyMode: mode, PACPath: ""}
	if mode == "direct" {
		host := strings.TrimSpace(ds.Network.GatewayHost)
		if host != "" && ds.Network.HTTPPort > 0 {
			body.DirectGateway = net.JoinHostPort(host, strconv.Itoa(ds.Network.HTTPPort))
		}
	}
	if len(ds.Network.Bypass) > 0 {
		body.Bypass = strings.Join(ds.Network.Bypass, ";")
	}
	return body
}
