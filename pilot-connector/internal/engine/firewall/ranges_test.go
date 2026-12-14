package firewall

import (
	"strings"
	"testing"
)

func TestExceptRangesExcludeApplianceAndLoopback(t *testing.T) {
	got, err := ipv4ExceptRanges([]string{"192.168.122.79"})
	if err != nil {
		t.Fatal(err)
	}
	want := "0.0.0.0-126.255.255.255,128.0.0.0-192.168.122.78,192.168.122.80-255.255.255.255"
	if got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestExceptRangesMultipleAndAdjacent(t *testing.T) {
	got, err := ipv4ExceptRanges([]string{"10.0.0.2", "10.0.0.1", "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "0.0.0.0-10.0.0.0,10.0.0.3-126.255.255.255") {
		t.Fatalf("unexpected ranges: %s", got)
	}
}

func TestExceptRangesEdges(t *testing.T) {
	got, err := ipv4ExceptRanges([]string{"0.0.0.0", "255.255.255.255"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "0.0.0.1-126.255.255.255,128.0.0.0-255.255.255.254" {
		t.Fatalf("got %s", got)
	}
}

func TestExceptRangesRejectsHostnamesAndIPv6(t *testing.T) {
	for _, bad := range []string{"appliance.local", "fe80::1", ""} {
		if _, err := ipv4ExceptRanges([]string{bad}); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}
