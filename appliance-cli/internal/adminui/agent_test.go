package adminui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
)

// On the appliance (root, no sidecar token) the CLI talks to the host agent.
func TestCommandsUseHostAgentSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "aui") // short: unix socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("SWG_ADMIN_URL", "")
	env := filepath.Join(dir, "runtime.env")
	if err := os.WriteFile(env, []byte("SWG_MGMT_IP=10.0.2.15\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "agent.token")
	token, err := agent.EnsureToken(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "a.sock")
	ln, err := agent.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := agent.New(agent.Config{Token: token, RuntimeEnv: env})
	go func() { _ = agent.Serve(ctx, ln, srv.Handler()) }()

	var stdout, stderr strings.Builder
	o := Options{AgentSocket: socket, AgentTokenFile: tokenFile, Stdout: &stdout, Stderr: &stderr}
	if code := Show(o); code != 0 {
		t.Fatalf("show exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), `"profile": "r1"`) || !strings.Contains(stdout.String(), `"https_url": "https://10.0.2.15:8443/"`) {
		t.Fatalf("show: %s", stdout.String())
	}
	stdout.Reset()
	o.Hours = 2
	if code := Hatch(o); code != 1 {
		t.Fatalf("hatch must be refused on R1, exit %d", code)
	}
	if !strings.Contains(stdout.String(), "HTTPS only") {
		t.Fatalf("hatch output: %s", stdout.String())
	}
	stdout.Reset()
	o.Scheme, o.Confirm = "https", true
	if code := SetHTTPS(o); code != 0 {
		t.Fatalf("set https exit %d: %s", code, stdout.String())
	}

	// A wrong token is refused, and with no socket the command falls back to the sidecar path.
	if err := os.WriteFile(tokenFile, []byte("wrong-token-wrong-token-wrong-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := Show(Options{AgentSocket: socket, AgentTokenFile: tokenFile, Stdout: &stdout, Stderr: &stderr}); code != 1 {
		t.Fatalf("wrong token exit %d", code)
	}
	t.Setenv("AMASTAN_ADMIN_TOKEN", "")
	t.Setenv("SWG_ADMIN_TOKEN", "")
	t.Setenv("HOME", dir)
	stderr.Reset()
	if code := Show(Options{AgentSocket: filepath.Join(dir, "none.sock"), AgentTokenFile: tokenFile, Stdout: &stdout, Stderr: &stderr}); code != 2 {
		t.Fatalf("no socket, no token: exit %d", code)
	}
	if !strings.Contains(stderr.String(), "no admin token") {
		t.Fatalf("fallback stderr: %s", stderr.String())
	}
}
