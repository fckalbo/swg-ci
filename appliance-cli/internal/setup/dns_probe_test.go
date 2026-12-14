package setup

import (
	"context"
	"net"
	"testing"
)

func TestProbeDNSServerUnreachable(t *testing.T) {
	SetDNSProbeHooksForTest(
		func(ctx context.Context, network, address string) (net.Conn, error) {
			return nil, context.DeadlineExceeded
		},
		func(ctx context.Context, server, qname string) error {
			return context.DeadlineExceeded
		},
	)
	t.Cleanup(ResetDNSProbeHooksForTest)
	got := ProbeDNSServer("192.0.2.53", "example.com")
	if got.OK || got.Detail != "DNS server unreachable" {
		t.Fatalf("%+v", got)
	}
}

func TestProbeDNSServerOK(t *testing.T) {
	SetDNSProbeHooksForTest(
		func(ctx context.Context, network, address string) (net.Conn, error) {
			return &net.TCPConn{}, nil
		},
		func(ctx context.Context, server, qname string) error {
			return nil
		},
	)
	t.Cleanup(ResetDNSProbeHooksForTest)
	got := ProbeDNSServer("127.0.0.1", "example.com")
	if !got.OK {
		t.Fatalf("%+v", got)
	}
}
