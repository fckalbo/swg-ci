package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/app"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/client"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pac"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/tray"
)

const reEnrollMsg = "Device revoked or not found. Generate a new enrollment code in Admin → Endpoints and run:\n  pilot-connect enroll --code <CODE> --server <URL>"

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
	case "tray":
		err = tray.Run()
	case "dlp-flush":
		err = cmdDlpFlush()
	case "dlp-sensor":
		err = cmdDlpSensor()
	case "reconcile-once":
		err = cmdReconcileOnce()
	case "run-service":
		err = cmdRunService()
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
	fmt.Print(`Usage: pilot-connect <command> [options]

Commands:
  enroll      --code CODE --server URL     Register device with enrollment code
  heartbeat                              Send heartbeat (requires prior enroll)
  status                                 Show device_id, server URL, last heartbeat
  install-ca  [--ca PATH] [--system]     Import pilot CA (Linux)
  fetch-pac   [--server URL] [--token JWT] [--out FILE]
  tray                                   Windows system tray agent (status + heartbeat)
  dlp-flush                              Upload offline DLP spool to appliance
  dlp-sensor                             Run USB/sync visibility sensor (Windows)
  reconcile-once                         One Desired-State reconcile cycle
  run-service                            Foreground Desired-State service loop

Environment:
  PILOT_STATE_DIR              State directory (default: ~/.config/ai-swg-pilot)
  PILOT_ADMIN_TOKEN            Bearer JWT for fetch-pac
  PILOT_CA_CERT                PEM path for TLS pinning (overrides state ca_cert_path)
  PILOT_INSECURE_SKIP_VERIFY=1 Lab builds only (-tags lab); shipped builds ignore it
`)
}

func defaultCAPath() string {
	if v := os.Getenv("PILOT_CA_CERT"); v != "" {
		return v
	}
	f, _ := state.Load()
	if f.CACertPath != "" {
		return f.CACertPath
	}
	if root := os.Getenv("PILOT_REPO_ROOT"); root != "" {
		return filepath.Join(root, "certs", "ca.crt")
	}
	return ""
}

func apiFromState(st state.File) (*client.API, error) {
	server := strings.TrimSpace(st.Server)
	if server == "" {
		return nil, fmt.Errorf("not enrolled — run enroll first")
	}
	return client.New(server, resolveCA(st))
}

func resolveCA(st state.File) string {
	if v := os.Getenv("PILOT_CA_CERT"); v != "" {
		return v
	}
	if st.CACertPath != "" {
		return st.CACertPath
	}
	return defaultCAPath()
}

func cmdEnroll(args []string) error {
	code, server := "", ""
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
		default:
			return fmt.Errorf("unknown arg %s", args[i])
		}
	}
	if code == "" || server == "" {
		return fmt.Errorf("usage: pilot-connect enroll --code CODE --server URL")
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
	st.DeviceID = resp.DeviceID
	st.DeviceToken = resp.DeviceToken
	st.Server = strings.TrimRight(server, "/")
	if err := state.Save(st); err != nil {
		return err
	}
	if err := state.TouchHeartbeat(); err != nil {
		return err
	}
	fmt.Printf("Enrolled device_id=%s\n", resp.DeviceID)
	return nil
}

func cmdHeartbeat() error {
	st, err := state.Load()
	if err != nil {
		return err
	}
	token := identity.CurrentDeviceToken()
	if token == "" || st.Server == "" {
		return fmt.Errorf("not enrolled — run enroll first")
	}
	api, err := apiFromState(st)
	if err != nil {
		return err
	}
	code, body, err := api.Heartbeat(token)
	if err != nil {
		return err
	}
	switch code {
	case 200:
		if err := state.TouchHeartbeat(); err != nil {
			return err
		}
		fmt.Println("ok")
		return nil
	case 404:
		_ = state.ClearEnrollment()
		return fmt.Errorf("%s\n(response: %s)", reEnrollMsg, strings.TrimSpace(string(body)))
	case 401:
		_ = state.ClearEnrollment()
		return fmt.Errorf("device token invalid — re-enroll required\n(response: %s)", strings.TrimSpace(string(body)))
	case 403:
		return fmt.Errorf("license invalid on appliance — contact your administrator\n(response: %s)", strings.TrimSpace(string(body)))
	default:
		return fmt.Errorf("heartbeat HTTP %d: %s", code, strings.TrimSpace(string(body)))
	}
}

func cmdStatus() error {
	st, err := state.Load()
	if err != nil {
		return err
	}
	for _, key := range []struct {
		label string
		val   string
	}{
		{"device_id", st.DeviceID},
		{"server", st.Server},
		{"last_heartbeat", st.LastHeartbeat},
		{"ca_cert_path", st.CACertPath},
	} {
		v := key.val
		if v == "" {
			v = "—"
		}
		fmt.Printf("%s: %s\n", key.label, v)
	}
	if st.DeviceID == "" && st.Server == "" {
		fmt.Println("(not enrolled)")
		return nil
	}
	snap := agent.Refresh()
	fmt.Printf("overall: %s\n", snap.Overall.Label())
	fmt.Printf("server_reachable: %v\n", snap.ServerReachable)
	fmt.Printf("license_status: %s\n", snap.LicenseStatus)
	fmt.Printf("license_valid: %v\n", snap.LicenseValid)
	fmt.Printf("gateway_ca_installed: %v (%s)\n", snap.CAInstalled, snap.CADetail)
	fmt.Printf("web_filtering: %v\n", snap.WebFiltering)
	fmt.Printf("email_filtering: %v\n", snap.EmailFiltering)
	if snap.LastError != "" {
		fmt.Printf("detail: %s\n", snap.LastError)
	}
	return nil
}

func cmdInstallCA(args []string) error {
	caPath := defaultCAPath()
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
		default:
			return fmt.Errorf("unknown arg %s", args[i])
		}
	}
	if caPath == "" {
		return fmt.Errorf("CA path required (pass --ca PATH or set PILOT_CA_CERT)")
	}
	if _, err := os.Stat(caPath); err != nil {
		return fmt.Errorf("CA not found at %s", caPath)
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
			if i >= len(args) {
				return fmt.Errorf("--server requires a value")
			}
			server = args[i]
		case "--token":
			i++
			if i >= len(args) {
				return fmt.Errorf("--token requires a value")
			}
			token = args[i]
		case "--out":
			i++
			if i >= len(args) {
				return fmt.Errorf("--out requires a path")
			}
			out = args[i]
		default:
			return fmt.Errorf("unknown arg %s", args[i])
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
	if server == "" {
		return fmt.Errorf("server URL required (--server or enroll first)")
	}

	api, err := client.New(server, resolveCA(st))
	if err != nil {
		return err
	}

	var pacText string
	profile, err := api.FetchClientGateway(token)
	if err == nil {
		upPort := 0
		if profile.UpstreamParentProxyPort != nil {
			upPort = *profile.UpstreamParentProxyPort
		}
		pacText = pac.Build(pac.Profile{
			GatewayHost:             profile.GatewayHost,
			HTTPPort:                profile.HTTPPort,
			HTTPSPort:               profile.HTTPSPort,
			BypassList:              profile.BypassList,
			UpstreamParentProxyHost: profile.UpstreamParentProxyHost,
			UpstreamParentProxyPort: upPort,
			SourceURL:               server + "/admin/network/client-gateway",
		})
	} else {
		fallback := filepath.Join(repoRoot(), "config", "pilot-proxy.pac")
		raw, readErr := os.ReadFile(fallback)
		if readErr != nil {
			return fmt.Errorf("client-gateway fetch failed (%v) and no fallback at %s", err, fallback)
		}
		fmt.Fprintf(os.Stderr, "WARN: using fallback PAC %s\n", fallback)
		pacText = string(raw)
	}

	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(out, []byte(pacText), 0o644); err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

func repoRoot() string {
	if v := os.Getenv("PILOT_REPO_ROOT"); v != "" {
		return v
	}
	return "."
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
	n, err := dlp.FlushFromState()
	if err != nil {
		return err
	}
	fmt.Printf("flushed %d endpoint DLP events\n", n)
	return nil
}

func cmdDlpSensor() error {
	st, err := state.Load()
	if err != nil {
		return err
	}
	token := identity.CurrentDeviceToken()
	if token == "" {
		return fmt.Errorf("not enrolled — run enroll first")
	}
	api, err := apiFromState(st)
	if err != nil {
		return err
	}
	var syncRoots []string
	if pol, err := api.FetchDlpPolicy(token); err == nil {
		if roots, ok := pol["sync_folder_roots"].([]any); ok {
			for _, r := range roots {
				if s, ok := r.(string); ok {
					syncRoots = append(syncRoots, s)
				}
			}
		}
	}
	sensor := dlp.NewSensor(token, syncRoots, func(ev dlp.Event) {
		_ = dlp.AppendSpool(token, ev)
		fmt.Printf("dlp event action=%s dest=%s path=%s\n", ev.Action, ev.DestClass, ev.Path)
	})
	sensor.Start()
	fmt.Println("DLP sensor running — Ctrl+C to stop; events spool offline until dlp-flush")
	// Flush periodically while running.
	go func() {
		for {
			time.Sleep(60 * time.Second)
			if n, err := dlp.FlushSpool(st.Server, token); err == nil && n > 0 {
				fmt.Printf("auto-flushed %d events\n", n)
			}
		}
	}()
	select {}
}
