//go:build !lab

package client

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

func TestNewIgnoresInsecureSkipWhenUnpinnedShipped(t *testing.T) {
	// F-128: shipped CLI/API client ignores the env even when unpinned.
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	transport.AppliancePinned = func() bool { return false }
	t.Cleanup(func() { transport.AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	api, err := New("https://203.0.113.9:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	if tlsInsecureSkip(api.HTTPClient) {
		t.Fatal("shipped client must not skip TLS")
	}
}
