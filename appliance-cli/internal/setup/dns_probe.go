package setup

import (
	"context"
	"net"
	"os"
	"strings"
	"time"
)

const defaultProbeDNSName = "example.com"

// DNSProbeResult is a detailed DNS check outcome.
type DNSProbeResult struct {
	OK      bool
	Detail  string
	ReachOK bool
}

var dnsDialFn = func(ctx context.Context, network, address string) (net.Conn, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext(ctx, network, address)
}

var dnsExchangeFn = func(ctx context.Context, server, qname string) error {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dnsDialFn(ctx, "udp", net.JoinHostPort(server, "53"))
		},
	}
	_, err := resolver.LookupHost(ctx, qname)
	return err
}

// ProbeDNSServer queries qname via the configured recursive server.
func ProbeDNSServer(server, qname string) DNSProbeResult {
	server = strings.TrimSpace(server)
	if server == "" {
		return DNSProbeResult{Detail: "no DNS server configured"}
	}
	if qname == "" {
		qname = probeDNSName()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if !pingHost(ctx, server) {
		conn, err := dnsDialFn(ctx, "udp", net.JoinHostPort(server, "53"))
		if err != nil {
			return DNSProbeResult{Detail: "DNS server unreachable", ReachOK: false}
		}
		_ = conn.Close()
	}
	err := dnsExchangeFn(ctx, server, qname)
	if err != nil {
		if strings.Contains(err.Error(), "server misbehaving") || strings.Contains(err.Error(), "i/o timeout") {
			return DNSProbeResult{Detail: "DNS server unreachable", ReachOK: false}
		}
		return DNSProbeResult{Detail: "name not found", ReachOK: true}
	}
	return DNSProbeResult{OK: true, Detail: "DNS OK", ReachOK: true}
}

func probeDNSName() string {
	if n := strings.TrimSpace(os.Getenv("AMASTAN_PROBE_DNS_NAME")); n != "" {
		return n
	}
	return defaultProbeDNSName
}

// SetDNSProbeHooksForTest replaces dial/exchange for unit tests.
func SetDNSProbeHooksForTest(dial func(context.Context, string, string) (net.Conn, error), exchange func(context.Context, string, string) error) {
	if dial != nil {
		dnsDialFn = dial
	}
	if exchange != nil {
		dnsExchangeFn = exchange
	}
}

func ResetDNSProbeHooksForTest() {
	dnsDialFn = func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, network, address)
	}
	dnsExchangeFn = func(ctx context.Context, server, qname string) error {
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				return dnsDialFn(ctx, "udp", net.JoinHostPort(server, "53"))
			},
		}
		_, err := resolver.LookupHost(ctx, qname)
		return err
	}
}
