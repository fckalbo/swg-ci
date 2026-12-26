//go:build windows

package tray

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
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
	mActivity      *systray.MenuItem // W7 AS-7: "Activity record: on" (click: the notice)
	mActivityWhen  *systray.MenuItem // the ruled sentence under it
	mSoftOpen      *systray.MenuItem
	mSoftChrome    *systray.MenuItem
	mSoftFF        *systray.MenuItem
	mSoftBrave     *systray.MenuItem
	ipcClient      *ipc.Client
	trayMutex      windows.Handle
	lastJob        ipc.SoftwareJob
	pendingJustify ipc.JustifyReq
	lastActivity   *ipc.ActivityHealth // this session's block from the last health answer
	notices        noticeTracker
	watchers       *watcherSet // W10 A30: the DLP watchers, run per the service's DLP flags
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
	mActivity = systray.AddMenuItem("Activity record: on", "")
	mActivity.Hide()
	mActivityWhen = systray.AddMenuItem("", "")
	mActivityWhen.Disable()
	mActivityWhen.Hide()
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

	startSessionChannels() // nothing runs until the service says a DLP channel is on (A30)
	go connectIPC()
	go refreshLoop()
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
			case <-mActivity.ClickedCh:
				openNotice()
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

// connectIPC holds the tray's connection to the service. tray.hello makes it this session's tray
// connection (the activity record's tray-alive signal, W7 AS-7); the service measures the session
// from this process. When the service goes away the tray stops its DLP watchers, hides the
// activity line, and dials again.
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
		if err := c.Call(ipc.Message{Type: ipc.TypeTrayHello, ID: "tray-hello"}); err != nil {
			log.Printf("tray.hello: %v", err)
		}
		_ = c.GetHealth()
		<-c.Done()
		mu.Lock()
		if ipcClient == c {
			ipcClient = nil
		}
		mu.Unlock()
		onServiceGone()
		time.Sleep(3 * time.Second)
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
		if json.Unmarshal(msg.Body, &h) != nil {
			return
		}
		if mDLP != nil {
			mDLP.SetTitle(fmt.Sprintf("DLP spool: %d", h.DLPSpoolDepth))
		}
		onServiceHealth(h)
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

// sessionWatchers builds the tray's DLP watchers, one per session channel (a test swaps it).
var sessionWatchers = func(forward func(dlp.Event)) map[string]func(context.Context) {
	return map[string]func(context.Context){
		domain.DestClipboard: channels.NewClipboardWatcher(forward).Run,
		domain.DestPrint:     channels.NewPrintWatcher(forward).Run,
	}
}

// startSessionChannels builds the DLP watchers without starting any (W10 A30): each runs only
// while the DLP flags of the service's health answer have its channel on.
func startSessionChannels() {
	forward := func(ev dlp.Event) {
		mu.Lock()
		c := ipcClient
		mu.Unlock()
		if c == nil {
			return
		}
		_ = c.PostDLPEvent(ev)
	}
	set := newWatcherSet(sessionWatchers(forward))
	mu.Lock()
	watchers = set
	mu.Unlock()
}

// onServiceHealth applies one health answer: the DLP watchers follow the DLP flags (A30), and the
// activity line and notice follow this session's activity block (W7 AS-7).
func onServiceHealth(h ipc.HealthBody) {
	mu.Lock()
	set := watchers
	lastActivity = h.Activity
	line := notices.next(h.Activity)
	mu.Unlock()
	if set != nil {
		set.apply(channelsOn(h.DLPChannels))
	}
	showActivityLine(line)
	if line.AutoOpen {
		openNotice()
	}
}

// onServiceGone: the pipe to the service closed. Its policy is unknown, so every DLP watcher
// stops and the activity line is hidden until the next answer.
func onServiceGone() {
	mu.Lock()
	set := watchers
	lastActivity = nil
	mu.Unlock()
	if set != nil {
		set.stopAll()
	}
	showActivityLine(activityLine{})
}

func showActivityLine(l activityLine) {
	if mActivity == nil || mActivityWhen == nil {
		return
	}
	if !l.Show {
		mActivity.Hide()
		mActivityWhen.Hide()
		return
	}
	mActivity.SetTitle(l.Title)
	mActivity.SetTooltip(l.Hint)
	mActivityWhen.SetTitle(l.When)
	mActivity.Show()
	mActivityWhen.Show()
}

// openNotice opens the notice page (a test swaps it).
var openNotice = OpenDashboardNotice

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
