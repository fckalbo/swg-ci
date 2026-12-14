package pac

import "strings"
import "testing"

func TestBuildDirectBypass(t *testing.T) {
	out := Build(Profile{
		GatewayHost: "10.0.0.5",
		HTTPPort:    80,
		HTTPSPort:   443,
		BypassList:  []string{"*.corp.local", "intranet"},
	})
	if !strings.Contains(out, `shExpMatch(host, "*.corp.local")`) {
		t.Fatalf("missing corp bypass: %s", out)
	}
	if !strings.Contains(out, "PROXY 10.0.0.5:80") {
		t.Fatalf("missing proxy chain: %s", out)
	}
}

func TestBuildUpstreamChain(t *testing.T) {
	out := Build(Profile{
		GatewayHost:             "10.0.0.5",
		HTTPPort:                80,
		HTTPSPort:               443,
		UpstreamParentProxyHost: "parent.example",
		UpstreamParentProxyPort: 3128,
	})
	if !strings.Contains(out, "PROXY parent.example:3128") {
		t.Fatalf("missing parent proxy: %s", out)
	}
}
