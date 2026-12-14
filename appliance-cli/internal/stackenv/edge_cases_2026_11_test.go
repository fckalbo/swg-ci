package stackenv

import (
	"strings"
	"testing"
)

// Backend audit 2026-11: plane address and Admin UI name edge cases a real box meets.

func TestHostFromCIDRPlainRefusesLoopbackAndUnspecified(t *testing.T) {
	for _, in := range []string{"127.0.0.1", "0.0.0.0", "::1", "2001:db8::1", "10.0.0", "abc"} {
		if _, err := HostFromCIDR(in); err == nil {
			t.Errorf("HostFromCIDR(%q) accepted", in)
		}
	}
	if got, err := HostFromCIDR(" 10.8.10.8/24 "); err != nil || got != "10.8.10.8" {
		t.Errorf("HostFromCIDR padded CIDR = %q, %v", got, err)
	}
}

// BE-C02: the CIDR branch skips the loopback/unspecified check the plain branch has.
func TestHostFromCIDRCIDRFormLoopbackKnownBug(t *testing.T) {
	for _, in := range []string{"127.0.0.1/8", "0.0.0.0/24"} {
		if _, err := HostFromCIDR(in); err == nil {
			t.Logf("BE-C02 known bug: HostFromCIDR(%q) accepted", in)
		} else {
			t.Fatalf("BE-C02 looks fixed for %q: turn this into a refusal assertion", in)
		}
	}
}

func TestValidAdminNameEdgeCases(t *testing.T) {
	ok := []string{"swg", "swg.corp.example", "SWG.Corp.Example.", "xn--socit-esa.fr", strings.Repeat("a", 63) + ".lab"}
	bad := []string{"", ".", "a..b", "-swg.lab", "swg-.lab", "société.fr", "swg lab", "swg_lab",
		strings.Repeat("a", 64) + ".lab", strings.Repeat("a.", 127) + "ab"}
	for _, n := range ok {
		if !ValidAdminName(n) {
			t.Errorf("ValidAdminName(%q) = false, want true", n)
		}
	}
	for _, n := range bad {
		if ValidAdminName(n) {
			t.Errorf("ValidAdminName(%q) = true, want false", n)
		}
	}
}

// BE-C03: an IPv4-shaped name passes as a DNS name, so the cert SAN becomes DNS:1.2.3.4.
func TestValidAdminNameIPShapedKnownBug(t *testing.T) {
	if ValidAdminName("192.168.1.10") {
		t.Logf("BE-C03 known bug: IP-shaped Admin UI name accepted as DNS name")
	} else {
		t.Fatalf("BE-C03 looks fixed: assert refusal instead")
	}
}
