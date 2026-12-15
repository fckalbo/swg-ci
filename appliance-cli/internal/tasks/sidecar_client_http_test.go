package tasks

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type countingRoundTripper struct {
	count int
	next  http.RoundTripper
}

func (c *countingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	c.count++
	if c.next != nil {
		return c.next.RoundTrip(req)
	}
	return http.DefaultTransport.RoundTrip(req)
}

func TestFetchSidecarTasksAllowsLoopbackPlainHTTP(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"items":[]}`))
	}))
	defer srv.Close()

	t.Setenv("SWG_ADMIN_URL", srv.URL) // httptest is 127.0.0.1
	t.Setenv("AMASTAN_ADMIN_TOKEN", "test-token-loopback")
	t.Setenv("SWG_ADMIN_TOKEN", "")

	res := FetchSidecarTasks("", "", false, srv.Client())
	if !res.Known {
		t.Fatalf("loopback http must be allowed, got message=%q err=%v", res.Message, res.HTTPError)
	}
	if hits == 0 {
		t.Fatal("expected a request to loopback http server")
	}
	if strings.Contains(res.Message, "test-token-loopback") {
		t.Fatalf("token leaked in message: %q", res.Message)
	}
}

func TestFetchSidecarTasksRefusesPlainHTTPNonLoopback(t *testing.T) {
	counter := &countingRoundTripper{}
	client := &http.Client{Transport: counter}

	t.Setenv("SWG_ADMIN_URL", "http://192.168.1.50:8010")
	t.Setenv("AMASTAN_ADMIN_TOKEN", "test-token-must-not-travel")
	t.Setenv("SWG_ADMIN_TOKEN", "")

	res := FetchSidecarTasks("", "", false, client)
	if res.Known {
		t.Fatal("plain http to LAN must be refused")
	}
	want := "sidecar tasks: not known (refusing to send token over plain http to 192.168.1.50)"
	if res.Message != want {
		t.Fatalf("message=%q want %q", res.Message, want)
	}
	if counter.count != 0 {
		t.Fatalf("must not make a request, made %d", counter.count)
	}
	if strings.Contains(res.Message, "test-token-must-not-travel") {
		t.Fatalf("token leaked in message: %q", res.Message)
	}
}

func TestFetchSidecarTasksAllowsHTTPSAnywhere(t *testing.T) {
	// Use a local TLS server; host is loopback but scheme is https — allowed anywhere.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"items":[]}`))
	}))
	defer srv.Close()

	t.Setenv("SWG_ADMIN_URL", srv.URL)
	t.Setenv("AMASTAN_ADMIN_TOKEN", "test-token-https")
	t.Setenv("SWG_ADMIN_TOKEN", "")

	res := FetchSidecarTasks("", "", false, srv.Client())
	if !res.Known {
		t.Fatalf("https must be allowed, got message=%q err=%v", res.Message, res.HTTPError)
	}
	if strings.Contains(res.Message, "test-token-https") {
		t.Fatalf("token leaked in message: %q", res.Message)
	}
}

func TestFetchSidecarTasksRefusesPlainHTTPHostnameLAN(t *testing.T) {
	counter := &countingRoundTripper{}
	client := &http.Client{Transport: counter}

	t.Setenv("SWG_ADMIN_URL", "http://appliance.lab:8010")
	t.Setenv("AMASTAN_ADMIN_TOKEN", "tok")
	t.Setenv("SWG_ADMIN_TOKEN", "")

	res := FetchSidecarTasks("", "", false, client)
	if res.Known {
		t.Fatal("plain http to non-loopback host must be refused")
	}
	if !strings.Contains(res.Message, "refusing to send token over plain http to appliance.lab") {
		t.Fatalf("message=%q", res.Message)
	}
	if counter.count != 0 {
		t.Fatalf("must not make a request, made %d", counter.count)
	}
}
