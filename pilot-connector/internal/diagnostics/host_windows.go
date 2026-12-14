//go:build windows

package diagnostics

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type hostInfo struct {
	Hostname     string
	Domain       string
	DomainJoined bool
	IPAddresses  []string
	OS           string
}

func collectHostInfo() hostInfo {
	h, _ := os.Hostname()
	domain, joined := windowsDomain()
	ips := localIPs()
	osName := windowsOS()
	return hostInfo{
		Hostname:     h,
		Domain:       domain,
		DomainJoined: joined,
		IPAddresses:  ips,
		OS:           osName,
	}
}

func agentProcessRunning() (bool, string) {
	if exe, err := os.Executable(); err == nil {
		if strings.EqualFold(filepath.Base(exe), "SWG-Agent.exe") {
			return true, "SWG-Agent.exe is running (PID " + fmt.Sprint(os.Getpid()) + ")"
		}
	}
	cmd := hiddenexec.Command("tasklist", "/FI", "IMAGENAME eq SWG-Agent.exe", "/NH")
	out, err := cmd.Output()
	if err != nil {
		return false, "Could not query process list"
	}
	if strings.Contains(strings.ToLower(string(out)), "swg-agent.exe") {
		return true, "SWG-Agent.exe is running"
	}
	return false, "SWG-Agent.exe not running — use Start SWG Tray or sign in again"
}

func localIPs() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			ip = ip.To4()
			if ip == nil {
				continue
			}
			ips = append(ips, ip.String())
		}
	}
	return ips
}

func windowsDomain() (domain string, joined bool) {
	// NetGetJoinInformation via netapi32
	var name *uint16
	var bufType uint32
	ret, _, _ := procNetGetJoinInformation.Call(
		0, // local computer
		uintptr(unsafe.Pointer(&name)),
		uintptr(unsafe.Pointer(&bufType)),
	)
	if ret != 0 || name == nil {
		return "WORKGROUP", false
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(name)))
	domain = windows.UTF16PtrToString(name)
	joined = bufType == 3 // NetSetupDomainName
	if domain == "" {
		domain = "WORKGROUP"
	}
	return domain, joined
}

func windowsOS() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer k.Close()
	name, _, _ := k.GetStringValue("ProductName")
	display, _, _ := k.GetStringValue("DisplayVersion")
	build, _, _ := k.GetStringValue("CurrentBuildNumber")
	if name == "" {
		return "Windows"
	}
	if display != "" {
		return strings.TrimSpace(name + " " + display)
	}
	if build != "" {
		return strings.TrimSpace(name + " (build " + build + ")")
	}
	return strings.TrimSpace(name)
}

var (
	modNetapi32               = syscall.NewLazyDLL("netapi32.dll")
	procNetGetJoinInformation = modNetapi32.NewProc("NetGetJoinInformation")
	procNetApiBufferFree      = modNetapi32.NewProc("NetApiBufferFree")
)
