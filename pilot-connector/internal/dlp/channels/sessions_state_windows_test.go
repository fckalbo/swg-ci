//go:build windows

package channels

import (
	"testing"

	"golang.org/x/sys/windows"
)

// The portable WTS state constants equal the system's (WTS_CONNECTSTATE_CLASS). Compiled by
// GOOS=windows go vet; runs on a Windows PC.
func TestWTSStateConstantsMatchTheSystems(t *testing.T) {
	pairs := []struct {
		name      string
		ours, sys uint32
	}{
		{"Active", wtsActive, windows.WTSActive},
		{"Connected", wtsConnected, windows.WTSConnected},
		{"ConnectQuery", wtsConnectQuery, windows.WTSConnectQuery},
		{"Shadow", wtsShadow, windows.WTSShadow},
		{"Disconnected", wtsDisconnected, windows.WTSDisconnected},
		{"Idle", wtsIdle, windows.WTSIdle},
		{"Listen", wtsListen, windows.WTSListen},
		{"Reset", wtsReset, windows.WTSReset},
		{"Down", wtsDown, windows.WTSDown},
		{"Init", wtsInit, windows.WTSInit},
	}
	for _, p := range pairs {
		if p.ours != p.sys {
			t.Errorf("WTS%s: ours %d, system %d", p.name, p.ours, p.sys)
		}
	}
}
