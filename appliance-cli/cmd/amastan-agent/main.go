// Command amastan-agent is the R1 host agent (internal/agent): the Admin UI's
// bridge to the host for the Admin UI name and vendor support access.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func main() {
	breakglass.SanitizeProcessEnv()
	socket := flag.String("socket", agent.DefaultSocket, "Unix socket path")
	tokenFile := flag.String("token-file", agent.DefaultTokenFile, "shared token file (created if missing)")
	flag.Parse()
	log.SetFlags(0)

	if os.Geteuid() != 0 {
		log.Fatal("amastan-agent: must run as root")
	}
	token, err := agent.EnsureToken(*tokenFile)
	if err != nil {
		log.Fatalf("amastan-agent: token: %v", err)
	}
	srv := agent.New(agent.Config{
		Token:        token,
		RuntimeEnv:   breakglass.RuntimeMgmtEnvFile,
		CertPath:     agent.DefaultCertPath,
		SetAdminName: setAdminName,
		ProbeHTTPS:   agent.ProbeHTTPS,
		SSHStatus:    breakglass.ReadStatus,
		SSHRevoke:    breakglass.Revoke,
		SSHInstall: func(bundle, sig []byte) error {
			return breakglass.InstallBundleData(bundle, sig, time.Now())
		},
		ApplianceID: func() string {
			id, _ := breakglass.ReadLocalApplianceID()
			return id
		},
		Logf: log.Printf,
	})
	ln, err := agent.Listen(*socket)
	if err != nil {
		log.Fatalf("amastan-agent: listen %s: %v", *socket, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	log.Printf("amastan-agent: listening on %s", *socket)
	if err := agent.Serve(ctx, ln, srv.Handler()); err != nil {
		log.Fatalf("amastan-agent: %v", err)
	}
}

// setAdminName runs the same allowlisted verb as console menu 3. It restarts
// the stack, so it can take a few minutes on a slow first start.
func setAdminName(name string) error {
	arg := name
	if arg == "" {
		arg = priv.AdminNameClear
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, plan.ResolvePrivBin(), priv.VerbAdminNameSet, arg).CombinedOutput() //nolint:gosec // fixed verb, validated name
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if msg := strings.TrimSpace(lines[len(lines)-1]); msg != "" {
			return fmt.Errorf("%s", msg)
		}
		return err
	}
	return nil
}
