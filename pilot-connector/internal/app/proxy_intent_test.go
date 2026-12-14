package app

import (
	"encoding/json"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

func TestProxyApplyFromDesiredDirect(t *testing.T) {
	body := proxyApplyFromDesired(domain.DesiredState{
		Network: domain.NetworkPolicy{
			ProxyMode:   "direct",
			GatewayHost: "192.0.2.10",
			HTTPPort:    80,
			Bypass:      []string{"localhost", "127.0.0.1"},
		},
	})
	if body.ProxyMode != "direct" || body.DirectGateway != "192.0.2.10:80" {
		t.Fatalf("%+v", body)
	}
	if body.PACPath != "" {
		t.Fatalf("pac_path set in direct: %+v", body)
	}
	if body.Bypass != "localhost;127.0.0.1" {
		t.Fatalf("bypass=%q", body.Bypass)
	}
}

func TestProxyApplyFromDesiredEmptyDirectGateway(t *testing.T) {
	body := proxyApplyFromDesired(domain.DesiredState{
		Network: domain.NetworkPolicy{ProxyMode: "direct"},
	})
	if body.DirectGateway != "" {
		t.Fatalf("must not invent gateway: %+v", body)
	}
}

func TestProxyApplyFromDesiredPacCoercedToDirect(t *testing.T) {
	body := proxyApplyFromDesired(domain.DesiredState{
		Network: domain.NetworkPolicy{
			ProxyMode:   "pac",
			PACURL:      "file:///C:/ProgramData/AI-SWG/pilot/proxy.pac",
			GatewayHost: "192.0.2.10",
			HTTPPort:    80,
		},
	})
	if body.ProxyMode != "direct" || body.PACPath != "" || body.DirectGateway != "192.0.2.10:80" {
		t.Fatalf("pac must coerce to direct without pac_path: %+v", body)
	}
}

func TestProxyApplyJSONHasFourFields(t *testing.T) {
	raw, err := json.Marshal(ipc.ProxyApplyBody{})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"proxy_mode", "pac_path", "direct_gateway", "bypass"} {
		if _, ok := got[k]; !ok {
			t.Fatalf("missing %s in %s", k, raw)
		}
	}
	if _, ok := got["pac_file"]; ok {
		t.Fatalf("legacy pac_file still present: %s", raw)
	}
}
