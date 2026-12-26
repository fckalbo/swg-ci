package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-4: POST /pilot/activity/events (design §3.7; contract_v1.json "events").

func batch() domain.ActivityBatch {
	return domain.ActivityBatch{V: 1, SentAt: "2027-01-12T09:30:00.000Z", BootID: "b", Events: []domain.ActivityEvent{{
		EventID: "e1", Seq: 1, Kind: "program_start", OccurredAt: "2027-01-12T09:14:58.120Z", LastAt: "2027-01-12T09:14:58.120Z",
		Count: 1, UserSID: "S-1-5-21-1-2-3-1105", UserAccount: `EXAMPLE\user.one`, SessionID: 2,
		Program: &domain.ActivityProgram{Name: "example.exe", HashStatus: "ok", Signature: "embedded"},
	}}}
}

// §3.9 ":8010 HTTP enrol, :8443 TLS control plane": never over plain HTTP. No request is made.
func TestActivityPostRefusesPlainHTTP(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	if _, err := c.PostActivityEvents(context.Background(), "tok", batch()); err == nil {
		t.Fatal("posted over plain HTTP")
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("a request reached the plain-HTTP server")
	}
}

func TestActivityPostSendsTheBatchToTheTLSRoute(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/pilot/activity/events" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			t.Errorf("headers %v", r.Header)
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var b domain.ActivityBatch
		if err := dec.Decode(&b); err != nil || len(b.Events) != 1 || b.Events[0].EventID != "e1" {
			t.Errorf("body %+v %v", b, err)
		}
		_, _ = w.Write([]byte(`{"accepted":1,"duplicates":0,"refused_not_enabled":0}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	a, err := c.PostActivityEvents(context.Background(), "tok", batch())
	if err != nil || a.Accepted != 1 {
		t.Fatalf("%+v %v", a, err)
	}
}

// 403 ACTIVITY_OFF and 429 Retry-After come back typed, so the sensor can act on them.
func TestActivityPostReadsOffAndRetryAfter(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		header string
		body   string
		want   domain.ActivityPostError
	}{
		"off (detail)": {403, "", `{"detail":{"code":"ACTIVITY_OFF"}}`, domain.ActivityPostError{Status: 403, Code: "ACTIVITY_OFF"}},
		"off (flat)":   {403, "", `{"code":"ACTIVITY_OFF"}`, domain.ActivityPostError{Status: 403, Code: "ACTIVITY_OFF"}},
		"rate":         {429, "30", `{"detail":"slow down"}`, domain.ActivityPostError{Status: 429, RetryAfter: 30 * time.Second}},
		"rate no hint": {429, "", ``, domain.ActivityPostError{Status: 429, RetryAfter: time.Minute}},
		"too big":      {422, "", `{"detail":"too many events"}`, domain.ActivityPostError{Status: 422}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if c.header != "" {
					w.Header().Set("Retry-After", c.header)
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			cl := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
			_, err := cl.PostActivityEvents(context.Background(), "tok", batch())
			var pe *domain.ActivityPostError
			if !errors.As(err, &pe) {
				t.Fatalf("error %v is not an ActivityPostError", err)
			}
			if pe.Status != c.want.Status || pe.Code != c.want.Code || pe.RetryAfter != c.want.RetryAfter {
				t.Fatalf("got %+v want %+v", *pe, c.want)
			}
		})
	}
}
