package adminui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestShowAndSetHTTPS(t *testing.T) {
	var gotPut map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/admin/preferences/admin-ui" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"scheme": "http", "https_serving": false})
		case http.MethodPut:
			_ = json.NewDecoder(r.Body).Decode(&gotPut)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "scheme": "https", "https_serving": true})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	var stdout, stderr strings.Builder
	o := Options{BaseURL: srv.URL, Token: "test-token", Stdout: &stdout, Stderr: &stderr, HTTP: srv.Client()}
	if code := Show(o); code != 0 {
		t.Fatalf("show exit %d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"scheme": "http"`) {
		t.Fatalf("show output: %s", stdout.String())
	}

	stdout.Reset()
	o.Scheme = "https"
	o.Confirm = true
	if code := SetHTTPS(o); code != 0 {
		t.Fatalf("set exit %d stderr=%s body=%s", code, stderr.String(), stdout.String())
	}
	if gotPut["scheme"] != "https" || gotPut["confirm"] != true {
		t.Fatalf("put body %#v", gotPut)
	}
}

func TestSetHTTPRejectedAndHatchBounds(t *testing.T) {
	o := Options{Stderr: io.Discard, Stdout: io.Discard, Token: "x", BaseURL: "http://127.0.0.1:9"}
	o.Scheme = "http"
	if code := SetHTTPS(o); code != 2 {
		t.Fatalf("http scheme exit %d", code)
	}
	o.Scheme = "https"
	o.Confirm = false
	if code := SetHTTPS(o); code != 2 {
		t.Fatalf("missing confirm exit %d", code)
	}
	if code := Hatch(Options{Hours: 0.1, Stderr: io.Discard, Stdout: io.Discard}); code != 2 {
		t.Fatalf("short hatch exit %d", code)
	}
	if code := Hatch(Options{Hours: 48, Stderr: io.Discard, Stdout: io.Discard}); code != 2 {
		t.Fatalf("long hatch exit %d", code)
	}
}

func TestHatchPutsHours(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "http_mode": "hatch"})
	}))
	defer srv.Close()
	var stdout strings.Builder
	code := Hatch(Options{
		BaseURL: srv.URL,
		Token:   "t",
		Hours:   2,
		Stdout:  &stdout,
		HTTP:    srv.Client(),
	})
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got["hatch_hours"] != float64(2) {
		t.Fatalf("body %#v", got)
	}
}
