//go:build linux

package rbiopen

import (
	"errors"
	"testing"
)

// W7-LINUX P1a: the Linux agent opens no browser yet. OpenHTTPS returned nil, so the reconciler
// logged "opened" and marked the launch seen (gap probe P10). It must fail instead.
func TestLinuxOpenHTTPSSaysItCannot(t *testing.T) {
	if err := OpenHTTPS("https://kasm.example.test/session"); err == nil {
		t.Fatal("nothing was opened: OpenHTTPS must return an error on Linux")
	}
}

// W7-LINUX L4 (parity row 15): with the service running, the open is handed to the signed-in
// user's session helper (Opener); its answer is the result. A non-http URL never reaches it.
func TestLinuxOpenHTTPSGoesThroughTheSessionHelper(t *testing.T) {
	old := Opener
	t.Cleanup(func() { Opener = old })
	var got []string
	Opener = func(u string) error { got = append(got, u); return nil }
	if err := OpenHTTPS(" https://kasm.example.test/s "); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"file:///etc/shadow", "--help", "javascript:alert(1)", "https://"} {
		if err := OpenHTTPS(bad); err == nil {
			t.Errorf("%q was handed on", bad)
		}
	}
	if len(got) != 1 || got[0] != "https://kasm.example.test/s" {
		t.Fatalf("opener got %v", got)
	}
	Opener = func(string) error { return errTest }
	if err := OpenHTTPS("https://kasm.example.test/"); err != errTest {
		t.Fatalf("the helper's failure is the result: %v", err)
	}
}

var errTest = errors.New("helper: xdg-open exited 4")

// Round 3 (session review P4): the service-side check is as strict as the helper's (checkOpenURL):
// a URL with userinfo, spaces or control characters is never handed on.
func TestLinuxOpenHTTPSRefusesUserinfoAndControlCharacters(t *testing.T) {
	old := Opener
	t.Cleanup(func() { Opener = old })
	var got []string
	Opener = func(u string) error { got = append(got, u); return nil }
	for _, bad := range []string{
		"https://user:pass@kasm.example.test/s",
		"https://user@kasm.example.test/s",
		"https://kasm.example.test/a b",
		"https://kasm.example.test/\x00",
		"https://kasm.example.test/\x1b[2J",
	} {
		if err := OpenHTTPS(bad); err == nil {
			t.Errorf("%q was handed on", bad)
		}
	}
	if len(got) != 0 {
		t.Fatalf("opener got %q", got)
	}
}
