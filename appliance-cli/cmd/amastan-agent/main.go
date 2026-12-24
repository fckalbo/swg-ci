// Command amastan-agent is the R1 host agent (internal/agent): the Admin UI's
// bridge to the host for the Admin UI name and vendor support access.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskusage"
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
	// System › Health disk card: the host's own volumes (the sidecar only sees its container).
	disk := &diskusage.Collector{MaxAge: 5 * time.Minute}
	go disk.Refresh()
	// System › Health node facts: read-only host probes (disk encryption, clock, images, version).
	facts := &agent.HostNodeFacts{
		RootDevice:     diskencrypt.RootSourceDevice,
		Timedatectl:    agent.RunTimedatectl,
		ManifestPath:   agent.DefaultImagesManifest,
		ImagePresent:   agent.DockerImagePresent,
		ReleaseEnvPath: agent.DefaultReleaseEnv,
		MaxAge:         30 * time.Second,
	}
	cfg := agent.Config{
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
		DiskUsage: disk.Report,
		GrowRoot:  growRoot,
		NodeFacts: facts.Collect,
		Logf:      log.Printf,
		// W9-2 metrics push: files under /var/lib/amastan/metrics-push, service via amastan-priv.
		MetricsPushDir:     agent.DefaultMetricsPushDir,
		MetricsPushRun:     metricsPushRun,
		MetricsPushRunning: metricsPushRunning,
		DataPrefixes:       func() ([]netip.Prefix, error) { return agent.RuntimeDataPrefixes(breakglass.RuntimeMgmtEnvFile) },
		// W9-6 "Use my monitoring": amastan-priv own-monitoring on|off.
		OwnMonitoringRun: ownMonitoringRun,
		// W9-4 company sign-in: amastan-priv keycloak-broker-apply|test with a staged file.
		BrokerStagingDir: agent.DefaultBrokerStagingDir,
		BrokerRun:        agent.PrivBrokerRunner(plan.ResolvePrivBin()),
		MgmtEgressState:  agent.DefaultMgmtEgressState,
	}
	updateConfig(&cfg)
	srv := agent.New(cfg)
	ln, err := agent.Listen(*socket)
	if err != nil {
		log.Fatalf("amastan-agent: listen %s: %v", *socket, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	// System › Updates: remove update files nobody installed within a day (now, then hourly).
	go srv.RunUpdateSlotSweeper(ctx, time.Hour)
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
	return privError(out, err)
}

// growRoot runs the same allowlisted verb as the console's "Use new disk space"
// (amastan-priv grow-root: free disk space into the Docker volume).
func growRoot() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, plan.ResolvePrivBin(), priv.VerbGrowRoot).CombinedOutput() //nolint:gosec // fixed verb, no arguments
	return privError(out, err)
}

// metricsPushRun runs amastan-priv metrics-push start|reload|stop (W9-2 §4.6).
func metricsPushRun(action string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, plan.ResolvePrivBin(), priv.VerbMetricsPush, action).CombinedOutput() //nolint:gosec // fixed verb, start|reload|stop
	return privError(out, err)
}

// ownMonitoringRun runs amastan-priv own-monitoring on|off (W9-6 §5.2) and reads its one-line JSON
// reply. Its priv.OwnMonitoringRefused error is ruling Q3 (the operator's module list names obs_full).
func ownMonitoringRun(on bool) (agent.OwnMonitoringResult, error) {
	action := "off"
	if on {
		action = "on"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, plan.ResolvePrivBin(), priv.VerbOwnMonitoring, action) //nolint:gosec // fixed verb, on|off
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(stderr.String(), priv.OwnMonitoringRefused) {
			return agent.OwnMonitoringResult{}, agent.ErrOwnMonitoringConflict
		}
		return agent.OwnMonitoringResult{}, privError(stderr.Bytes(), err)
	}
	return agent.ParseOwnMonitoringReply(on, stdout.Bytes())
}

// metricsPushRunning reports whether a metrics-push container runs (read-only docker ps). When docker
// cannot answer it says "running", so the next step is a stop or a SIGHUP whose failure is reported,
// never a silent "nothing to do" that would leave the service up.
func metricsPushRunning() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/docker", "ps", "-q", "--filter", "label=com.docker.compose.service=metrics-push").Output() //nolint:gosec // fixed argv
	if err != nil {
		log.Printf("amastan-agent: metrics push: docker ps failed: %v", err)
		return true
	}
	return strings.TrimSpace(string(out)) != ""
}

// privError turns a failed amastan-priv run into its last output line.
func privError(out []byte, err error) error {
	if err == nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if msg := strings.TrimSpace(lines[len(lines)-1]); msg != "" {
		return fmt.Errorf("%s", msg)
	}
	return err
}
