package channels

import "testing"

// W7 integration (lead review of 89a609c00): a session counts as signed in only while it is
// active or disconnected (switched away, the user's programs still running). Every other WTS state
// has nobody logged on, and session 0 is never listed. The check is a pure function so it runs on
// every OS; the Windows reader calls it on each WTS row.
func TestSignedInStateIsActiveOrDisconnected(t *testing.T) {
	cases := []struct {
		name  string
		state uint32
		want  bool
	}{
		{"Active", wtsActive, true},
		{"Connected", wtsConnected, false},
		{"ConnectQuery", wtsConnectQuery, false},
		{"Shadow", wtsShadow, false},
		{"Disconnected", wtsDisconnected, true},
		{"Idle", wtsIdle, false},
		{"Listen", wtsListen, false},
		{"Reset", wtsReset, false},
		{"Down", wtsDown, false},
		{"Init", wtsInit, false},
		{"unknown 10", 10, false},
	}
	for _, c := range cases {
		if got := signedInState(c.state); got != c.want {
			t.Errorf("signedInState(%s=%d) = %v, want %v", c.name, c.state, got, c.want)
		}
	}
	if listedSession(0, wtsActive) || listedSession(0, wtsDisconnected) {
		t.Error("session 0 is listed")
	}
	if !listedSession(2, wtsActive) || !listedSession(3, wtsDisconnected) || listedSession(4, wtsListen) {
		t.Error("listedSession does not follow signedInState")
	}
}
