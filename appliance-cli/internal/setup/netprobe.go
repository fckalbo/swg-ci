package setup

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"
)

// ProbeResult is a recorded network check.
type ProbeResult struct {
	PingOK         bool
	DNSOK          bool
	UpdateOK       bool
	UpdatesOffline bool
	Ran            bool
	Detail         string
}

// NetworkProbe runs reachability checks.
type NetworkProbe interface {
	Check(d Draft) ProbeResult
}

// LiveProbe pings the gateway, queries DNS, and optionally checks an update host.
type LiveProbe struct{}

func (LiveProbe) Check(d Draft) ProbeResult {
	n := d.Network
	res := ProbeResult{Detail: "checks complete", Ran: true}
	updatesMode := strings.EqualFold(strings.TrimSpace(d.Traffic.Updates), "online")
	if !updatesMode {
		res.UpdatesOffline = true
		res.UpdateOK = true
	}
	gw := strings.TrimSpace(n.Gateway)
	if gw == "" {
		res.PingOK = false
		res.Detail = "no gateway configured"
		return res
	}
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer pingCancel()
	res.PingOK = pingHost(pingCtx, gw)

	dnsServer := ""
	if len(n.DNS) > 0 {
		dnsServer = strings.TrimSpace(n.DNS[0])
	}
	dnsRes := ProbeDNSServer(dnsServer, probeDNSName())
	res.DNSOK = dnsRes.OK
	updateCtx, updateCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer updateCancel()
	host := updateServerHost()
	if updatesMode && host != "" {
		res.UpdateOK = pingHost(updateCtx, host)
	}
	var parts []string
	if res.PingOK {
		parts = append(parts, "gateway OK")
	} else {
		parts = append(parts, "gateway unreachable")
	}
	if dnsRes.Detail != "" {
		parts = append(parts, dnsRes.Detail)
	}
	if res.UpdatesOffline {
		parts = append(parts, "updates offline")
	} else if host != "" && updatesMode {
		if res.UpdateOK {
			parts = append(parts, "update server OK")
		} else {
			parts = append(parts, "update server unreachable")
		}
	}
	res.Detail = strings.Join(parts, "; ")
	return res
}

func pingHost(ctx context.Context, host string) bool {
	cmd := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "2", host)
	if err := cmd.Run(); err != nil {
		if net.ParseIP(host) != nil {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:443", host), 2*time.Second)
			if err == nil {
				_ = conn.Close()
				return true
			}
		}
		return false
	}
	return true
}

// updateServerHost is the update server the probe pings: none is configured on the appliance
// (W9-SEC1 R4: AMASTAN_UPDATE_PROBE_HOST removed, nothing set it).
func updateServerHost() string {
	return ""
}
