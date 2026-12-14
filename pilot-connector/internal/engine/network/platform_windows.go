//go:build windows

package network

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"
	"golang.org/x/sys/windows/registry"
)

func platformProxyHooks() (
	applyPAC func(pacFile string, lock bool) error,
	applyDirect func(net domain.NetworkPolicy) error,
	read func() (mode, pacURL string, err error),
) {
	return applyWinProxy, applyWinDirect, readWinProxy
}

// applyWinProxy writes the PAC path for the *current* registry hive.
// When running as SYSTEM (Session 0), also stage the PAC under ProgramData and
// write a machine-wide intent key so the tray can apply HKCU for the logged-on user.
func applyWinProxy(pacFile string, lock bool) error {
	abs, err := filepath.Abs(pacFile)
	if err != nil {
		return err
	}
	pacURL := "file:///" + filepath.ToSlash(abs)

	// Always record machine intent for tray IPC / diagnostics.
	if err := writeMachinePACIntent(abs, lock); err != nil {
		// Non-fatal if policy hive locked.
		_ = err
	}

	// Apply to HKCU of whoever is running this process (interactive user or tray helper).
	if err := applyHKCUPac(pacURL); err != nil {
		// SYSTEM service cannot set interactive user HKCU — tray will apply via IPC.
		if isLikelySystem() {
			return nil
		}
		return err
	}
	_ = lock
	return nil
}

func writeMachinePACIntent(pacFile string, lock bool) error {
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Policies\AI-SWG\Network`,
		registry.SET_VALUE,
	)
	if err != nil {
		// Fallback to HKCU policy path for non-admin lab installs.
		key, _, err = registry.CreateKey(
			registry.CURRENT_USER,
			`SOFTWARE\AI-SWG\Network`,
			registry.SET_VALUE,
		)
		if err != nil {
			return err
		}
	}
	defer key.Close()
	if err := key.SetStringValue("PACFile", pacFile); err != nil {
		return err
	}
	lockDw := uint32(0)
	if lock {
		lockDw = 1
	}
	return key.SetDWordValue("LockUserChanges", lockDw)
}

func applyWinDirect(net domain.NetworkPolicy) error {
	proxy, err := DirectGatewayAddr(net)
	if err != nil {
		return err
	}
	bypass := strings.Join(net.Bypass, ";")
	_ = applyAllUsersDirect(proxy, bypass)
	_ = writeMachineDirectIntent(proxy, net.LockUserChanges)
	_ = applyProxyLock(net.LockUserChanges)
	_ = hiddenexec.Command("netsh", "winhttp", "set", "proxy", proxy, bypass).Run()
	return nil
}

func applyAllUsersDirect(proxy, bypass string) error {
	_ = applyHKCUDirect(proxy, bypass)
	users, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer users.Close()
	names, err := users.ReadSubKeyNames(-1)
	if err != nil && len(names) == 0 {
		return nil
	}
	for _, sid := range names {
		if !strings.HasPrefix(sid, "S-1-5-21-") || strings.HasSuffix(sid, "_Classes") {
			continue
		}
		key, _, err := registry.CreateKey(
			registry.USERS,
			sid+`\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
			registry.SET_VALUE,
		)
		if err != nil {
			continue
		}
		_ = key.SetDWordValue("ProxyEnable", 1)
		_ = key.SetStringValue("ProxyServer", proxy)
		_ = key.SetStringValue("ProxyOverride", bypass)
		_ = key.DeleteValue("AutoConfigURL")
		key.Close()
	}
	return nil
}

func applyHKCUDirect(proxy, bypass string) error {
	key, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE,
	)
	if err != nil {
		if isLikelySystem() {
			return nil
		}
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	defer key.Close()
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := key.SetStringValue("ProxyServer", proxy); err != nil {
		return err
	}
	_ = key.SetStringValue("ProxyOverride", bypass)
	_ = key.DeleteValue("AutoConfigURL")
	return nil
}

func applyProxyLock(lock bool) error {
	if !lock {
		return nil
	}
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Policies\Microsoft\Internet Explorer\Control Panel`,
		registry.SET_VALUE,
	)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetDWordValue("Proxy", 1)
}

func writeMachineDirectIntent(proxy string, lock bool) error {
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Policies\AI-SWG\Network`,
		registry.SET_VALUE,
	)
	if err != nil {
		key, _, err = registry.CreateKey(
			registry.CURRENT_USER,
			`SOFTWARE\AI-SWG\Network`,
			registry.SET_VALUE,
		)
		if err != nil {
			return err
		}
	}
	defer key.Close()
	_ = key.DeleteValue("PACFile")
	_ = key.SetStringValue("AppliedMode", "direct")
	_ = key.SetStringValue("ProxyServer", proxy)
	lockDw := uint32(0)
	if lock {
		lockDw = 1
	}
	return key.SetDWordValue("LockUserChanges", lockDw)
}

func clearMachinePACIntent() error {
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		path := `SOFTWARE\Policies\AI-SWG\Network`
		if root == registry.CURRENT_USER {
			path = `SOFTWARE\AI-SWG\Network`
		}
		key, err := registry.OpenKey(root, path, registry.SET_VALUE)
		if err != nil {
			continue
		}
		_ = key.DeleteValue("PACFile")
		_ = key.SetStringValue("AppliedMode", "direct")
		key.Close()
	}
	return nil
}

// ApplyProxyForCurrentUser applies the explicit IPC payload. Never invents a gateway.
func ApplyProxyForCurrentUser(mode, pacPath, directGateway, bypass string) error {
	plan, err := PlanProxyForCurrentUser(mode, pacPath, directGateway, bypass)
	if err != nil {
		return err
	}
	return applyUserProxyPlan(plan)
}

func applyUserProxyPlan(plan UserProxyPlan) error {
	key, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE,
	)
	if err != nil {
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	defer key.Close()
	if plan.ClearAutoConfig {
		_ = key.DeleteValue("AutoConfigURL")
	}
	if plan.SetAutoConfig {
		if err := key.SetStringValue("AutoConfigURL", plan.AutoConfigURL); err != nil {
			return err
		}
		_ = key.SetDWordValue("ProxyEnable", 1)
	}
	if plan.SetProxyServer {
		if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
			return err
		}
		if err := key.SetStringValue("ProxyServer", plan.ProxyServer); err != nil {
			return err
		}
		if plan.Bypass != "" {
			_ = key.SetStringValue("ProxyOverride", plan.Bypass)
		}
	}
	return nil
}

func stripHKCUPac() error {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE,
	)
	if err != nil {
		return nil
	}
	defer key.Close()
	_ = key.DeleteValue("AutoConfigURL")
	return nil
}

func applyHKCUPac(pacURL string) error {
	key, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE,
	)
	if err != nil {
		return fmt.Errorf("open Internet Settings: %w", err)
	}
	defer key.Close()
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if _, _, err := key.GetStringValue("ProxyServer"); err != nil {
		// Missing ProxyServer: write nothing. Do not invent a lab hop.
	}
	return key.SetStringValue("AutoConfigURL", pacURL)
}

// ReadObservedProxyServer returns the current-user WinINET ProxyServer, or empty.
func ReadObservedProxyServer() string {
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE,
	)
	if err != nil {
		return ""
	}
	defer key.Close()
	s, _, err := key.GetStringValue("ProxyServer")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func readWinProxy() (mode, pacURL string, err error) {
	hkcuReadable := false
	hkcuEnable := uint64(0)
	hkcuServer := ""
	key, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE,
	)
	if err == nil {
		hkcuReadable = true
		defer key.Close()
		if url, _, e := key.GetStringValue("AutoConfigURL"); e == nil && url != "" {
			return "pac", url, nil
		}
		if en, _, e := key.GetIntegerValue("ProxyEnable"); e == nil {
			hkcuEnable = en
		}
		if s, _, e := key.GetStringValue("ProxyServer"); e == nil {
			hkcuServer = s
		}
		if hkcuEnable == 1 && strings.TrimSpace(hkcuServer) != "" {
			if pac, ok := anyUserPAC(); ok {
				return "pac", pac, nil
			}
			return "direct", "", nil
		}
	}
	if pac, ok := anyUserPAC(); ok {
		return "pac", pac, nil
	}
	if pac, ok := readMachinePACIntent(); ok {
		return "pac", "file:///" + filepath.ToSlash(pac), nil
	}
	if hkcuReadable && !isLikelySystem() && hkcuEnable != 1 {
		return "none", "", nil
	}
	if applied, ok := readMachineDirectIntent(); ok {
		return applied, "", nil
	}
	return "none", "", nil
}

func anyUserPAC() (string, bool) {
	users, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer users.Close()
	names, err := users.ReadSubKeyNames(-1)
	if err != nil && len(names) == 0 {
		return "", false
	}
	for _, sid := range names {
		if !strings.HasPrefix(sid, "S-1-5-21-") || strings.HasSuffix(sid, "_Classes") {
			continue
		}
		key, err := registry.OpenKey(
			registry.USERS,
			sid+`\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
			registry.QUERY_VALUE,
		)
		if err != nil {
			continue
		}
		url, _, err := key.GetStringValue("AutoConfigURL")
		key.Close()
		if err == nil && strings.TrimSpace(url) != "" {
			return url, true
		}
	}
	return "", false
}

func readMachineDirectIntent() (string, bool) {
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		path := `SOFTWARE\Policies\AI-SWG\Network`
		if root == registry.CURRENT_USER {
			path = `SOFTWARE\AI-SWG\Network`
		}
		key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := key.GetStringValue("AppliedMode")
		key.Close()
		if err == nil && strings.EqualFold(strings.TrimSpace(v), "direct") {
			return "direct", true
		}
	}
	return "", false
}

func readMachinePACIntent() (string, bool) {
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		path := `SOFTWARE\Policies\AI-SWG\Network`
		if root == registry.CURRENT_USER {
			path = `SOFTWARE\AI-SWG\Network`
		}
		key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := key.GetStringValue("PACFile")
		key.Close()
		if err == nil && v != "" {
			return v, true
		}
	}
	return "", false
}

// ReadStagedPACFile returns the PAC path staged by the service for tray HKCU apply.
func ReadStagedPACFile() (string, bool) {
	return readMachinePACIntent()
}

func isLikelySystem() bool {
	// USERNAME=SYSTEM or SESSIONNAME empty under SCM are common signals.
	u := os.Getenv("USERNAME")
	return u == "SYSTEM" || u == "" || os.Getenv("SWG_AGENT_SERVICE") == "1"
}
