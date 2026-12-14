//go:build windows

package osuser

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32                      = windows.NewLazySystemDLL("kernel32.dll")
	modWtsapi32                      = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSGetActiveConsoleSessionId = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQuerySessionInformationW  = modWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory                = modWtsapi32.NewProc("WTSFreeMemory")
)

const (
	wtsUserName   = 5
	wtsDomainName = 7
)

func lookupInteractive() string {
	session, _, _ := procWTSGetActiveConsoleSessionId.Call()
	sid := uint32(session)
	if sid == 0xFFFFFFFF {
		return ""
	}
	user := wtsString(sid, wtsUserName)
	if isServiceAccount(user) {
		return ""
	}
	domain := wtsString(sid, wtsDomainName)
	if domain != "" {
		return domain + `\` + user
	}
	return user
}

func isServiceAccount(user string) bool {
	u := strings.ToLower(strings.TrimSpace(user))
	switch u {
	case "", "system", "local system", "localsystem", "networkservice", "network service",
		"localservice", "local service":
		return true
	}
	return strings.HasSuffix(u, `\system`)
}

func wtsString(sessionID uint32, infoClass uint32) string {
	var buf *uint16
	var n uint32
	r1, _, _ := procWTSQuerySessionInformationW.Call(
		0,
		uintptr(sessionID),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&n)),
	)
	if r1 == 0 || buf == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return strings.TrimRight(windows.UTF16PtrToString(buf), "\x00")
}
