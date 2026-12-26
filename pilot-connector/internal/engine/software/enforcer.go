package software

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

var downloadBackoff = []time.Duration{2 * time.Second, 8 * time.Second, 30 * time.Second}

// Downloader fetches a package URL with the device bearer token.
type Downloader func(ctx context.Context, deviceToken, rawURL, dest string) error

// ProgressFunc reports download/install phase for the tray dashboard.
type ProgressFunc func(phase string, percent int, bytes, total int64)

// Enforcer inventories browsers and installs hash-pinned MSI packages.
type Enforcer struct {
	Download   Downloader
	RunMSI     func(ctx context.Context, path string) error
	Inventory  func() ([]domain.InstalledBrowser, error)
	WorkDir    string
	OnProgress ProgressFunc
	Sleep      func(time.Duration)
	// Pin loads the appliance pin. A package is installed only when the pinned box key signed
	// its entry (name, version, url, sha256, args); without a pin every package is refused (F-002).
	Pin func() (pin.Pin, error)

	// platform the OS-bound signature is checked against (W7 row 14); zero = this Windows MSI
	// enforcer. osBoundOnly: the v1/v2 forms are never accepted (the Linux .deb enforcer).
	platform    pin.Platform
	osBoundOnly bool
}

// windowsMSI is what this enforcer installs.
var windowsMSI = pin.Platform{OS: "windows", Format: "msi", Arch: runtime.GOARCH}

func (e *Enforcer) plat() pin.Platform {
	if e.platform.OS == "" {
		return windowsMSI
	}
	return e.platform
}

func (e *Enforcer) progress(phase string, percent int, bytes, total int64) {
	if e.OnProgress != nil {
		e.OnProgress(phase, percent, bytes, total)
	}
}

func NewEnforcer(download Downloader) *Enforcer {
	e := &Enforcer{Download: download}
	e.Inventory, e.RunMSI = platformSoftwareHooks()
	return e
}

func (e *Enforcer) workDir() string {
	if e.WorkDir != "" {
		return e.WorkDir
	}
	return filepath.Join(state.Dir(), "browser-packages")
}

func (e *Enforcer) ObserveInstalled(ctx context.Context) ([]domain.InstalledBrowser, error) {
	_ = ctx
	if e.Inventory == nil {
		return nil, nil
	}
	return e.Inventory()
}

func (e *Enforcer) Install(ctx context.Context, pkg domain.SoftwareBrowser, deviceToken string) error {
	id := strings.ToLower(strings.TrimSpace(pkg.ID))
	if id == "" || id == "edge" {
		return nil
	}
	if strings.TrimSpace(pkg.URL) == "" || strings.TrimSpace(pkg.SHA256) == "" {
		return fmt.Errorf("package %s missing url or sha256", id)
	}
	// Before download: the URL gets the device token, so an unsigned entry is not even fetched.
	if err := e.verify(pkg); err != nil {
		return err
	}
	if e.Download == nil {
		return fmt.Errorf("package download not configured")
	}
	if err := os.MkdirAll(e.workDir(), 0o700); err != nil {
		return err
	}
	dest := filepath.Join(e.workDir(), id+".msi")
	e.progress("download", 0, 0, 0)
	if err := e.downloadWithRetry(ctx, deviceToken, pkg.URL, dest); err != nil {
		return fmt.Errorf("download %s: %w", id, err)
	}
	e.progress("verify", 100, 0, 0)
	if err := verifySHA256(dest, pkg.SHA256); err != nil {
		_ = os.Remove(dest)
		return err
	}
	if e.RunMSI == nil {
		return fmt.Errorf("silent MSI install not supported on this platform")
	}
	// Before run: checked again against the pin as it is now.
	if err := e.verify(pkg); err != nil {
		_ = os.Remove(dest)
		return err
	}
	e.progress("install", 100, 0, 0)
	if err := e.RunMSI(ctx, dest); err != nil {
		return fmt.Errorf("msiexec %s: %w", id, err)
	}
	e.progress("done", 100, 0, 0)
	return nil
}

// SelfSoftwareID is the software entry id for this agent binary (F-117). A signed entry with
// this id whose version is lower than the running agent is refused.
const SelfSoftwareID = "swg-agent"

// verify refuses a package entry that the pinned appliance key did not sign. Signed args are
// refused too: this agent runs msiexec with fixed arguments and would silently drop them.
// F-115 freshness and F-117 self-downgrade are enforced here.
func (e *Enforcer) verify(pkg domain.SoftwareBrowser) error {
	code := "software:" + strings.ToLower(strings.TrimSpace(pkg.ID))
	if e.Pin == nil {
		return &pin.Refusal{Code: code + ":no_pin", Reason: "no appliance pin"}
	}
	p, err := e.Pin()
	if err != nil {
		return &pin.Refusal{Code: code + ":no_pin", Reason: err.Error()}
	}
	// W7 row 14: the row must be for this platform and signed in a form this agent accepts.
	if err := p.VerifySoftwareFor(pkg, e.plat(), !e.osBoundOnly, pin.Counters()); err != nil {
		return err
	}
	if len(pkg.Args) > 0 {
		return &pin.Refusal{Code: code + ":args_not_supported", Reason: "installer arguments are not supported by this agent"}
	}
	if err := refuseSelfDowngrade(pkg); err != nil {
		return err
	}
	// F-115: record the counter only after every other check passed.
	return p.AcceptSoftwareFor(pkg, e.plat(), !e.osBoundOnly, pin.Counters())
}

func (e *Enforcer) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (e *Enforcer) downloadWithRetry(ctx context.Context, deviceToken, rawURL, dest string) error {
	var last error
	for i := 0; i < 4; i++ {
		last = e.Download(ctx, deviceToken, rawURL, dest)
		if last == nil {
			return nil
		}
		if i == 3 {
			break
		}
		e.sleep(downloadBackoff[i])
	}
	return last
}
