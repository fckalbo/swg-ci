package diagnostics

import (
	"strings"
	"testing"
)

func TestParseServerEmptyIsNotLab(t *testing.T) {
	h, p := parseServer("")
	if h != "" || p != "" {
		t.Fatalf("empty server: got %s:%s", h, p)
	}
	if strings.Contains(h, "192.168.122.79") {
		t.Fatal("empty Server must not become lab .79")
	}
}

func TestParseServerLoopbackStaysLoopback(t *testing.T) {
	h, p := parseServer("http://127.0.0.1:8010")
	if h != "127.0.0.1" || p != "8010" {
		t.Fatalf("loopback: got %s:%s", h, p)
	}
	if h == "192.168.122.79" {
		t.Fatal("loopback Server must not become lab .79")
	}
}

func TestParseServerKeepsExplicitInput(t *testing.T) {
	h, p := parseServer("http://192.168.122.79:8010")
	if h != "192.168.122.79" || p != "8010" {
		t.Fatalf("enrolled server: got %s:%s", h, p)
	}
}

func TestResolveProxyNeverInventsLab(t *testing.T) {
	h, p := resolveProxy("", 0, "")
	if h != "" || p != "" {
		t.Fatalf("empty sources: got %s:%s", h, p)
	}
	if h == "192.168.122.79" || p == "80" && h == "192.168.122.79" {
		t.Fatal("empty proxy must not invent lab hop")
	}
	h, p = resolveProxy("", 0, "127.0.0.1:80")
	if h != "127.0.0.1" || p != "80" {
		t.Fatalf("observed: got %s:%s", h, p)
	}
	h, p = resolveProxy("192.0.2.10", 80, "127.0.0.1:80")
	if h != "192.0.2.10" || p != "80" {
		t.Fatalf("desired wins: got %s:%s", h, p)
	}
}

func TestScanHelpersRejectLabFallback(t *testing.T) {
	emptyH, _ := parseServer("")
	loopH, _ := parseServer("http://127.0.0.1:8010")
	proxyH, _ := resolveProxy("", 0, "")
	for name, host := range map[string]string{
		"empty server":    emptyH,
		"loopback server": loopH,
		"empty proxy":     proxyH,
	} {
		if host == "192.168.122.79" {
			t.Fatalf("%s invented lab host", name)
		}
	}
}
