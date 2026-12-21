//go:build windows

package tray

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/network"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/getlantern/systray"
	"golang.org/x/sys/windows"
)

//go:embed icon.ico
var iconOK []byte

//go:embed icon-warn.ico
var iconWarn []byte

//go:embed icon-error.ico
var iconError []byte

var (
	mu             sync.Mutex
	lastSnap       agent.Snapshot
	mServer        *systray.MenuItem
	mLicense       *systray.MenuItem
	mCA            *systray.MenuItem
	mWeb           *systray.MenuItem
	mEmail         *systray.MenuItem
	mHeartbeat     *systray.MenuItem
	mDLP           *systray.MenuItem
	mSoftOpen      *systray.MenuItem
	mSoftChrome    *systray.MenuItem
	mSoftFF        *systray.MenuItem
	mSoftBrave     *systray.MenuItem
	ipcClient      *ipc.Client
	trayMutex      windows.Handle
	lastJob        ipc.SoftwareJob
	pendingJustify ipc.JustifyReq
)

// Run blocks and runs the Windows system tray agent (UI + session-channel bridges only).
func Run() error {
	if lf := openTrayLog(); lf != nil {
		defer lf.Close()
		log.SetOutput(lf)
	}
	if alreadyRunning() {
		kind := openKindFromArgs()
		if kind == "" {
			kind = "open"
		}
		log.Printf("tray already running; request %s", kind)
		return writeOpenRequest(kind)
	}
	if kind := openKindFromArgs(); kind != "" {
		_ = writeOpenRequest(kind)
	}
	log.Printf("started user=%s pid=%d", os.Getenv("USERNAME"), os.Getpid())
	systray.Run(onReady, onExit)
	return nil
}

func onReady() {
	systray.SetIcon(iconOK)
	systray.SetTitle("Amastan")
	systray.SetTooltip("Amastan Endpoint Agent — loading…")

	systray.AddMenuItem("Amastan Endpoint Agent", "").Disable()
	systray.AddSeparator()
	mServer = systray.AddMenuItem("Server: …", "")
	mServer.Disable()
	mLicense = systray.AddMenuItem("License: …", "")
	mLicense.Disable()
	mCA = systray.AddMenuItem("Gateway CA: …", "")
	mCA.Disable()
	mWeb = systray.AddMenuItem("Web filtering: …", "")
	mWeb.Disable()
	mEmail = systray.AddMenuItem("Email filtering: …", "")
	mEmail.Disable()
	mDLP = systray.AddMenuItem("DLP spool: …", "")
	mDLP.Disable()
	mHeartbeat = systray.AddMenuItem("Last heartbeat: …", "")
	mHeartbeat.Disable()
	systray.AddSeparator()
	mRefresh := systray.AddMenuItem("Refresh now", "Poll server status")
	mBeat := systray.AddMenuItem("Send heartbeat", "POST /pilot/heartbeat")
	mSoftware := systray.AddMenuItem("Software", "Browsers cached on the appliance")
	mSoftOpen = mSoftware.AddSubMenuItem("Open software window", "Install browsers from the appliance")
	mSoftChrome = mSoftware.AddSubMenuItem("Install Chrome", "")
	mSoftFF = mSoftware.AddSubMenuItem("Install Firefox", "")
	mSoftBrave = mSoftware.AddSubMenuItem("Install Brave", "")
	mOpen := systray.AddMenuItem("Open", "Agent troubleshooting & diagnostics")
	mAdmin := systray.AddMenuItem("Open admin console", "Open appliance admin UI in browser")
	mQuit := systray.AddMenuItem("Quit", "Exit tray agent")

	go connectIPC()
	go refreshLoop()
	go sessionChannelLoop()
	go watchOpenRequest()
	consumeOpenRequest()
	// Second SetIcon after the shell is ready — Win11 can drop the first one.
	go func() {
		time.Sleep(1500 * time.Millisecond)
		mu.Lock()
		snap := lastSnap
		mu.Unlock()
		if snap.ServiceChecked {
			applySnapshot(snap) // never repaint a known problem as OK (AG-08)
			return
		}
		systray.SetIcon(iconOK)
		systray.SetTooltip("Amastan Endpoint Agent")
	}()

	go func() {
		for {
			select {
			case <-mRefresh.ClickedCh:
				applySnapshot(currentSnapshot())
			case <-mBeat.ClickedCh:
				if err := agent.SendHeartbeat(); err != nil {
					systray.SetTooltip("Heartbeat failed: " + err.Error())
				}
				applySnapshot(currentSnapshot())
			case <-mAdmin.ClickedCh:
				mu.Lock()
				url := adminURL(lastSnap.Server)
				mu.Unlock()
				if url != "" {
					_ = openURL(url)
				}
			case <-mSoftware.ClickedCh:
				OpenDashboardSoftware()
			case <-mSoftOpen.ClickedCh:
				OpenDashboardSoftware()
			case <-mSoftChrome.ClickedCh:
				requestSoftwareInstall("chrome")
			case <-mSoftFF.ClickedCh:
				requestSoftwareInstall("firefox")
			case <-mSoftBrave.ClickedCh:
				requestSoftwareInstall("brave")
			case <-mOpen.ClickedCh:
				OpenDashboard()
			case <-mQuit.ClickedCh:
				systray.Quit()
				return
			}
		}
	}()
}

func onExit() {
	if ipcClient != nil {
		_ = ipcClient.Close()
	}
	if trayMutex != 0 {
		_ = windows.CloseHandle(trayMutex)
	}
}

func connectIPC() {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := ipc.Dial(ctx, ipc.DefaultPipeName)
		cancel()
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}
		c.OnNotify = handleIPCNotify
		mu.Lock()
		ipcClient = c
		mu.Unlock()
		systray.SetTooltip("Amastan Endpoint Agent — connected to service")
		// Block until disconnect
		select {}
	}
}

func handleIPCNotify(msg ipc.Message) {
	switch msg.Type {
	case ipc.TypeSoftwareProgress:
		var job ipc.SoftwareJob
		if json.Unmarshal(msg.Body, &job) == nil {
			mu.Lock()
			lastJob = job
			mu.Unlock()
		}
	case ipc.TypeHealth:
		var h ipc.HealthBody
		if json.Unmarshal(msg.Body, &h) == nil && mDLP != nil {
			mDLP.SetTitle(fmt.Sprintf("DLP spool: %d", h.DLPSpoolDepth))
		}
	case ipc.TypeDLPJustifyReq:
		var req ipc.JustifyReq
		if json.Unmarshal(msg.Body, &req) != nil {
			return
		}
		if req.Message != "" {
			systray.SetTooltip("DLP justify: " + req.Message)
		}
		mu.Lock()
		pendingJustify = req
		mu.Unlock()
		OpenDashboardJustify()
		if dashboardPort == 0 {
			body, _ := json.Marshal(ipc.UnattendedJustify(req.CorrelationID))
			mu.Lock()
			c := ipcClient
			mu.Unlock()
			if c != nil {
				_ = c.Call(ipc.Message{Type: ipc.TypeDLPJustifyResp, Body: body})
			}
		}
	case ipc.TypeProxyApplyUser:
		var body ipc.ProxyApplyBody
		if json.Unmarshal(msg.Body, &body) != nil {
			return
		}
		_ = network.ApplyProxyForCurrentUser(body.ProxyMode, body.PACPath, body.DirectGateway, body.Bypass)
	}
}

func sessionChannelLoop() {
	ctx := context.Background()
	enforce := os.Getenv("SWG_DLP_ENFORCE") == "1"
	forward := func(ev dlp.Event) {
		mu.Lock()
		c := ipcClient
		mu.Unlock()
		if c == nil {
			return
		}
		_ = c.PostDLPEvent(ev)
	}
	go channels.NewClipboardWatcher(forward, enforce).Run(ctx)
	go channels.NewPrintWatcher(forward).Run(ctx)
}

func refreshLoop() {
	applySnapshot(currentSnapshot())
	tick := time.NewTicker(60 * time.Second)
	defer tick.Stop()
	for range tick.C {
		applySnapshot(currentSnapshot())
		mu.Lock()
		c := ipcClient
		mu.Unlock()
		if c != nil {
			_ = c.GetHealth()
		}
	}
}

// currentSnapshot is the appliance licence/CA probe (agent.Refresh) folded with what the agent
// service itself reports over the named pipe (health.get: device_id, proxy_ok, last_drift,
// last_heartbeat). The tray never says "Connected" or "Web filtering: active" from the licence
// probe alone (AG-08).
func currentSnapshot() agent.Snapshot {
	snap := agent.Refresh()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h, err := ipc.QueryHealth(ctx)
	if err != nil {
		log.Printf("service health over pipe: %v", err)
	}
	return agent.ApplyServiceHealth(snap, h, err, time.Now())
}

func applySnapshot(snap agent.Snapshot) {
	mu.Lock()
	lastSnap = snap
	mu.Unlock()

	switch snap.Overall {
	case agent.HealthOK:
		systray.SetIcon(iconOK)
	case agent.HealthWarn:
		systray.SetIcon(iconWarn)
	default:
		systray.SetIcon(iconError)
	}

	tooltip := fmt.Sprintf("Amastan Endpoint Agent — %s", snap.Overall.Label())
	if snap.LastError != "" {
		tooltip += ": " + snap.LastError
	}
	systray.SetTooltip(tooltip)
	systray.SetTitle("Amastan")

	if mServer != nil {
		conn := "offline"
		if snap.ServerReachable {
			conn = "connected"
		}
		mServer.SetTitle(fmt.Sprintf("Server: %s (%s)", snap.Server, conn))
	}
	if mLicense != nil {
		lic := snap.LicenseStatus
		if lic == "" {
			lic = "unknown"
		}
		state := "invalid"
		if snap.LicenseValid {
			state = "valid"
		}
		mLicense.SetTitle(fmt.Sprintf("License: %s (%s)", lic, state))
	}
	if mCA != nil {
		caState := "not installed"
		if snap.CAInstalled {
			caState = "installed"
		}
		mCA.SetTitle(fmt.Sprintf("Gateway CA: %s — %s", caState, snap.CADetail))
	}
	if mWeb != nil {
		mWeb.SetTitle("Web filtering: " + snap.WebFilteringLabel())
	}
	if mEmail != nil {
		e := "off"
		if snap.EmailFiltering {
			e = "active (appliance)"
		}
		mEmail.SetTitle("Email filtering: " + e)
	}
	if mHeartbeat != nil {
		hb := snap.LastHeartbeat
		if hb == "" {
			hb = "never"
		}
		mHeartbeat.SetTitle("Last heartbeat: " + hb)
	}
}

func adminURL(server string) string {
	if server == "" {
		return ""
	}
	// Prefer admin UI on :8081 when using community appliance tunnels.
	return server
}

func openURL(url string) error {
	return hiddenexec.Command("cmd", "/c", "start", "", url).Start()
}

func stateDir() string {
	if d := os.Getenv("PILOT_STATE_DIR"); d != "" {
		return d
	}
	return `C:\ProgramData\AI-SWG\pilot`
}

func openTrayLog() *os.File {
	_ = os.MkdirAll(stateDir(), 0o755)
	f, err := os.OpenFile(filepath.Join(stateDir(), "tray.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil
	}
	return f
}

func alreadyRunning() bool {
	name, err := windows.UTF16PtrFromString("Local\\AmastanSWGAgentTray")
	if err != nil {
		return false
	}
	// CreateMutex returns ERROR_ALREADY_EXISTS when another tray holds it.
	// Do not use GetLastError — a stale last-error makes the first instance
	// exit immediately and the icon never appears.
	h, err := windows.CreateMutex(nil, false, name)
	if h != 0 {
		trayMutex = h
	}
	if err == windows.ERROR_ALREADY_EXISTS {
		return true
	}
	return false
}

func openKindFromArgs() string {
	for _, a := range os.Args[1:] {
		switch strings.ToLower(a) {
		case "open", "--open", "dashboard":
			return "open"
		case "software", "--software":
			return "software"
		}
	}
	return ""
}

func openRequestPath() string {
	return filepath.Join(stateDir(), "open-ui")
}

func writeOpenRequest(kind string) error {
	_ = os.MkdirAll(stateDir(), 0o755)
	return os.WriteFile(openRequestPath(), []byte(kind), 0o644)
}

func consumeOpenRequest() {
	p := openRequestPath()
	b, err := os.ReadFile(p)
	if err != nil {
		return
	}
	_ = os.Remove(p)
	switch strings.TrimSpace(string(b)) {
	case "software":
		OpenDashboardSoftware()
	default:
		OpenDashboard()
	}
}

func watchOpenRequest() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for range tick.C {
		consumeOpenRequest()
	}
}

func requestSoftwareInstall(id string) {
	mu.Lock()
	c := ipcClient
	mu.Unlock()
	if c == nil {
		OpenDashboardSoftware()
		return
	}
	body, _ := json.Marshal(ipc.SoftwareInstallBody{ID: id})
	if err := c.Call(ipc.Message{Type: ipc.TypeSoftwareInstall, Body: body}); err != nil {
		log.Printf("software install %s: %v", id, err)
		OpenDashboardSoftware()
	}
}
