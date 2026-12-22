// SWG Agent CLI: enroll, status, diagnose, reconcile-once, dlp helpers.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/app"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/client"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	legacydlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pac"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "heartbeat":
		err = cmdHeartbeat()
	case "status":
		err = cmdStatus()
	case "install-ca":
		err = cmdInstallCA(os.Args[2:])
	case "fetch-pac":
		err = cmdFetchPAC(os.Args[2:])
	case "reconcile-once":
		err = cmdReconcileOnce()
	case "software":
		err = cmdSoftware(os.Args[2:])
	case "run-service":
		err = cmdRunService()
	case "dlp-flush":
		err = cmdDlpFlush()
	case "dlp-sensor":
		err = cmdDlpSensor()
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`Usage: swg-agent-cli <command> [options]

Commands:
  enroll         --server URL [--bundle DIR]   code from SWG_ENROLL_CODE (or --code CODE)
  heartbeat
  status
  install-ca     [--ca PATH] [--system]
  fetch-pac      [--server URL] [--token JWT] [--out FILE]
  reconcile-once One Desired-State Observe→Diff→Act→Report cycle
  software list
  software install <chrome|firefox|brave>
  run-service    Foreground reconcile loop
  dlp-flush
  dlp-sensor
`)
}

func resolveCA(st state.File) string {
	if v := os.Getenv("PILOT_CA_CERT"); v != "" {
		return v
	}
	if st.CACertPath != "" {
		return st.CACertPath
	}
	return ""
}

// enrolCodeEnv carries the enrolment code from Enroll-SWG-Agent.ps1 to enroll (never on a command line).
const enrolCodeEnv = "SWG_ENROLL_CODE"

func cmdEnroll(args []string) error {
	code, server, bundleDir := "", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--code":
			i++
			if i >= len(args) {
				return fmt.Errorf("--code requires a value")
			}
			code = args[i]
		case "--server":
			i++
			if i >= len(args) {
				return fmt.Errorf("--server requires a value")
			}
			server = args[i]
		case "--bundle":
			i++
			if i >= len(args) {
				return fmt.Errorf("--bundle requires a value")
			}
			bundleDir = args[i]
		default:
			return fmt.Errorf("unknown arg %s", args[i])
		}
	}
	// P3 ENROL-CODE-PS-EVENTLOG: Enroll-SWG-Agent.ps1 (the .bat, the MSI SwgEnroll action, the Setup
	// wizard) hands the code over in the environment, never as --code on a command line (process
	// auditing and the PowerShell event log record command lines). Read once, unset always, so
	// nothing this process starts inherits it.
	if code == "" {
		code = os.Getenv(enrolCodeEnv)
	}
	_ = os.Unsetenv(enrolCodeEnv)
	if code == "" || server == "" {
		return fmt.Errorf("usage: enroll --server URL, with the code in %s (or --code CODE)", enrolCodeEnv)
	}
	// The trust anchor comes from the install bundle, never from the network (F-002). Read it
	// before the one-time code is spent: without it this PC cannot be enrolled.
	if bundleDir == "" {
		if exe, err := os.Executable(); err == nil {
			bundleDir = filepath.Dir(exe)
		}
	}
	bundlePin, err := pin.FromBundleDir(bundleDir, pin.SourceEnrol)
	if err != nil {
		return fmt.Errorf("cannot enrol without the appliance key from the agent bundle (download a new bundle from the Admin UI and reinstall): %w", err)
	}
	st, _ := state.Load()
	api, err := client.New(server, resolveCA(st))
	if err != nil {
		return err
	}
	hostname, _ := os.Hostname()
	resp, err := api.Enroll(code, hostname, runtime.GOOS)
	if err != nil {
		return err
	}
	if err := bundlePin.MatchEnrol(resp.AppliancePin.CASHA256, resp.AppliancePin.BoxKeySHA256); err != nil {
		return fmt.Errorf("enrolment aborted, nothing saved: this bundle is not from the appliance that answered (%w)", err)
	}
	server = strings.TrimRight(server, "/")
	store := identity.NewStore()
	// AG-01: a DLP spool still under the previous enrolment's token-derived key is moved to the
	// device spool key before the new token replaces the old one (unopenable records: quarantine).
	if prev, err := store.Load(context.Background()); err == nil && prev.DeviceToken != "" {
		if err := legacydlp.MigrateSpool(prev.DeviceToken); err != nil {
			fmt.Fprintf(os.Stderr, "warning: DLP spool migrate: %v\n", err)
		}
	}
	if err := store.Save(context.Background(), ports.Identity{
		DeviceID:    resp.DeviceID,
		DeviceToken: resp.DeviceToken,
		Server:      server,
		CACertPath:  st.CACertPath,
	}); err != nil {
		return err
	}
	if err := store.SavePin(context.Background(), bundlePin); err != nil {
		return fmt.Errorf("save appliance pin: %w", err)
	}
	// F-115: enrolment is the trust root (a fresh enrol code and a bundle that matches the box
	// that answered), so the anti-replay high-water marks start again from this box. Without this,
	// a box whose clock once ran ahead and then lost Redis, or a box rolled back to a release that
	// signs only the legacy form, could never send this PC a CA, package or address again, and
	// re-enrolling would not recover it. Only a successful enrolment reaches this line.
	// The previous enrolment's cached desired state and applied version go too: identity.Save keeps
	// them across token refreshes and control-plane moves, but a new enrolment (maybe to another box)
	// starts clean, as it did before identity.Save kept unknown and cached keys.
	if err := state.PatchKeys(nil, "signed_counters", "applied_version", "desired_state_json"); err != nil {
		return fmt.Errorf("reset signing counters and cached desired state after enrolment: %w", err)
	}
	// F-208: do not mirror the clear device token into state.json. identity.Store already
	// wrote device_token_enc (DPAPI on Windows). Packaging scripts must not read a clear token.
	fmt.Printf("Enrolled device_id=%s\n", resp.DeviceID)
	return nil
}

func cmdHeartbeat() error {
	id, err := identity.NewStore().Load(context.Background())
	if err != nil {
		return err
	}
	if id.DeviceToken == "" || id.Server == "" {
		return fmt.Errorf("not enrolled")
	}
	api, err := client.New(id.Server, resolveCA(state.File{CACertPath: id.CACertPath}))
	if err != nil {
		return err
	}
	code, body, err := api.Heartbeat(id.DeviceToken)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("heartbeat HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
	_ = identity.NewStore().TouchHeartbeat(context.Background())
	fmt.Println("ok")
	return nil
}

func cmdStatus() error {
	st, err := state.Load()
	if err != nil {
		return err
	}
	id, _ := identity.NewStore().Load(context.Background())
	if st.DeviceID == "" {
		st.DeviceID = id.DeviceID
	}
	if st.Server == "" {
		st.Server = id.Server
	}
	pipeOK := false
	var health ipc.HealthBody
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	h, herr := ipc.QueryHealth(ctx)
	cancel()
	if herr == nil {
		pipeOK = true
		health = h
	}
	rs, _ := state.LoadRuntimeStatus()
	fmt.Print(formatStatus(st, health, pipeOK, rs, ""))
	if st.DeviceID == "" && id.DeviceID == "" {
		fmt.Println("(not enrolled)")
		return nil
	}
	snap := agent.Refresh()
	fmt.Printf("overall: %s\nproxy/license via tray snapshot\n", snap.Overall.Label())
	return nil
}

func formatStatus(st state.File, health ipc.HealthBody, pipeOK bool, rs state.RuntimeStatus, overall string) string {
	hb, src := state.StatusHeartbeat(health.LastHeartbeat, pipeOK, rs)
	var b strings.Builder
	fmt.Fprintf(&b, "device_id: %s\nserver: %s\nlast_heartbeat: %s\nheartbeat_source: %s\n",
		empty(st.DeviceID), empty(st.Server), empty(hb), src)
	if pipeOK {
		fmt.Fprintf(&b, "browser_ok: %v\nproxy_ok: %v\nca_ok: %v\ndns_ok: %v\n",
			health.BrowserOK, health.ProxyOK, health.CAOK, health.DNSOK)
		fmt.Fprintf(&b, "dlp_spool_depth: %d\ndlp_spool_quarantined: %d\ndlp_spool_quarantine_dropped: %d\n",
			health.DLPSpoolDepth, health.DLPSpoolQuarantined, health.DLPSpoolQuarantineDropped)
	}
	if overall != "" {
		fmt.Fprintf(&b, "overall: %s\n", overall)
	}
	return b.String()
}

func empty(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func cmdInstallCA(args []string) error {
	caPath := os.Getenv("PILOT_CA_CERT")
	system := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--ca":
			i++
			if i >= len(args) {
				return fmt.Errorf("--ca requires a path")
			}
			caPath = args[i]
		case "--system":
			system = true
		}
	}
	if caPath == "" {
		return fmt.Errorf("CA path required")
	}
	if err := ca.Install(caPath, system); err != nil {
		return err
	}
	st, _ := state.Load()
	st.CACertPath = caPath
	return state.Save(st)
}

func cmdFetchPAC(args []string) error {
	server, token, out := "", "", ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--server":
			i++
			server = args[i]
		case "--token":
			i++
			token = args[i]
		case "--out":
			i++
			out = args[i]
		}
	}
	st, _ := state.Load()
	if server == "" {
		server = st.Server
	}
	if token == "" {
		token = os.Getenv("PILOT_ADMIN_TOKEN")
	}
	defaultOut := filepath.Join(state.Dir(), "proxy.pac")
	if out == "" {
		out = defaultOut
	}
	mode := ""
	if id, err := identity.NewStore().Load(context.Background()); err == nil && id.DeviceToken != "" {
		srv := id.Server
		if srv == "" {
			srv = server
		}
		mode = controlplane.PeekProxyMode(context.Background(), srv, id.DeviceToken, resolveCA(st))
	}
	if pac.RefuseDefaultPACFile(out, defaultOut, mode) {
		return fmt.Errorf("desired proxy_mode=direct; not writing %s (pass --out)", defaultOut)
	}
	api, err := client.New(server, resolveCA(st))
	if err != nil {
		return err
	}
	profile, err := api.FetchClientGateway(token)
	if err != nil {
		return err
	}
	upPort := 0
	if profile.UpstreamParentProxyPort != nil {
		upPort = *profile.UpstreamParentProxyPort
	}
	text := pac.Build(pac.Profile{
		GatewayHost:             profile.GatewayHost,
		HTTPPort:                profile.HTTPPort,
		HTTPSPort:               profile.HTTPSPort,
		BypassList:              profile.BypassList,
		UpstreamParentProxyHost: profile.UpstreamParentProxyHost,
		UpstreamParentProxyPort: upPort,
		SourceURL:               server + "/admin/network/client-gateway",
	})
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(out, []byte(text), 0o644); err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

func cmdSoftware(args []string) error {
	action := "list"
	id := ""
	if len(args) > 0 {
		action = args[0]
	}
	if action == "install" {
		if len(args) < 2 {
			return fmt.Errorf("usage: software install <chrome|firefox|brave>")
		}
		id = args[1]
	} else if action != "list" {
		return fmt.Errorf("usage: software list | software install <id>")
	}
	a, err := app.New(config.Load())
	if err != nil {
		return err
	}
	ctx := context.Background()
	if action == "install" {
		if err := a.InstallSoftware(ctx, id); err != nil {
			return err
		}
		fmt.Printf("ok: requested %s and reconciled\n", id)
		return nil
	}
	snap, err := a.SoftwareSnapshot(ctx)
	if err != nil {
		return err
	}
	fmt.Println("available:")
	if len(snap.Available) == 0 {
		fmt.Println("  (none cached on appliance)")
	}
	for _, row := range snap.Available {
		fmt.Printf("  %s %s\n", row.ID, row.Version)
	}
	fmt.Println("assigned:")
	if len(snap.Assigned) == 0 {
		fmt.Println("  (none)")
	}
	for _, row := range snap.Assigned {
		fmt.Printf("  %s %s\n", row.ID, row.Version)
	}
	fmt.Println("installed:")
	if len(snap.Installed) == 0 {
		fmt.Println("  (none reported)")
	}
	for _, row := range snap.Installed {
		fmt.Printf("  %s %s\n", row.ID, row.Version)
	}
	return nil
}

func cmdReconcileOnce() error {
	a, err := app.New(config.Load())
	if err != nil {
		return err
	}
	return a.Reconciler.Once(context.Background())
}

func cmdRunService() error {
	a, err := app.New(config.Load())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return a.RunService(ctx)
}

func cmdDlpFlush() error {
	n, err := legacydlp.FlushFromState()
	if err != nil {
		return err
	}
	fmt.Printf("flushed %d endpoint DLP events\n", n)
	return nil
}

func cmdDlpSensor() error {
	id, err := identity.NewStore().Load(context.Background())
	if err != nil {
		return err
	}
	if id.DeviceToken == "" {
		return fmt.Errorf("not enrolled")
	}
	sensor := legacydlp.NewSensor(id.DeviceToken, nil, func(ev legacydlp.Event) {
		_ = legacydlp.AppendSpoolV2(id.DeviceToken, ev)
		fmt.Printf("dlp event action=%s dest=%s path=%s\n", ev.Action, ev.DestClass, ev.Path)
	})
	sensor.Start()
	fmt.Println("DLP sensor running")
	for {
		time.Sleep(time.Hour)
	}
}
