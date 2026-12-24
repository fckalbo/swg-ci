package agent

// W9-4 ruling LITE (CTO): company sign-in is not available on the Lite pack. When the stored
// SWG_COMPOSE_CMD in runtime.env is the Lite pack's (compose/packs/lite-pack.yml), apply and Test
// answer the one reason without staging a file or running amastan-priv. Same rule and words as the
// lab host agent (host-agent/swg_host_agent/broker_ops.py) and amastan-priv.

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	liteComposeEnv = `SWG_COMPOSE_CMD="docker compose -p amastan-community -f docker-compose.yml -f compose/layout/standard.yml ` +
		`-f compose/layout/lite.yml -f compose/packs/lite-pack.yml --profile appliance --profile sso -f compose/packs/lite-ml-pin.yml"`
	communityComposeEnv = `SWG_COMPOSE_CMD="docker compose -p amastan-community -f docker-compose.yml -f compose/layout/standard.yml ` +
		`-f compose/layout/lite.yml -f compose/packs/community-pack.yml -f compose/modules/keycloak-broker.yml --profile appliance --profile sso"`
)

func (bf *brokerFixture) runtimeEnv(t *testing.T, content *string) {
	t.Helper()
	p := filepath.Join(bf.dir, "etc", "amastan", "runtime.env")
	if content != nil {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("SWG_MGMT_IP=192.0.2.10\n"+*content+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bf.srv.cfg.RuntimeEnv = p
}

func TestBrokerIsRefusedOnLiteWithoutStagingOrRunning(t *testing.T) {
	for _, c := range []struct {
		path, body string
		want       map[string]any
	}{
		{"/v1/priv/keycloak-broker-apply", applyBody(7), map[string]any{"state": "failed", "revision": float64(7), "detail": stackenv.KeycloakBrokerLiteDetail}},
		{"/v1/priv/keycloak-broker-test", testBody(7), map[string]any{"state": "failed", "ok": false, "revision": float64(7), "detail": stackenv.KeycloakBrokerLiteDetail}},
	} {
		t.Run(c.path, func(t *testing.T) {
			bf := newBrokerFixture(t)
			env := liteComposeEnv
			bf.runtimeEnv(t, &env)
			code, out := bf.do(t, http.MethodPost, c.path, c.body)
			if code != http.StatusOK || len(out) != len(c.want) {
				t.Fatalf("%d %v", code, out)
			}
			for k, v := range c.want {
				if out[k] != v {
					t.Fatalf("%s: got %v, want %v (%v)", k, out[k], v, out)
				}
			}
			if len(bf.calls) != 0 {
				t.Fatalf("amastan-priv ran on Lite: %v", bf.calls)
			}
			if _, err := os.Stat(bf.staging); !os.IsNotExist(err) {
				t.Fatalf("a request was staged on Lite (%v)", err)
			}
		})
	}
}

func TestBrokerNotLiteGoesOnToAmastanPriv(t *testing.T) {
	community := communityComposeEnv
	empty := ""
	for name, content := range map[string]*string{"no runtime.env": nil, "empty": &empty, "community": &community} {
		t.Run(name, func(t *testing.T) {
			bf := newBrokerFixture(t)
			bf.runtimeEnv(t, content)
			bf.result = BrokerResult{ExitCode: 0, Stdout: []byte(`{"state":"applied","revision":7,"detail":""}`)}
			code, out := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(7))
			if code != http.StatusOK || out["state"] != "applied" || len(bf.calls) != 1 {
				t.Fatalf("%d %v calls %v", code, out, bf.calls)
			}
		})
	}
}
