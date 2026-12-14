package controlplane

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

func TestPostDLPEventsFullPreservesDecisions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pilot/dlp/events" {
			t.Fatalf("path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(domain.DLPEventsResponse{
			Accepted: 1,
			Decisions: []domain.DLPDecision{{
				CorrelationID: "ep-1",
				Verdict:       "block",
				PolicyAction:  "block",
			}},
		})
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	resp, err := c.PostDLPEventsFull(context.Background(), "tok", []domain.DLPEvent{{
		Path: "x", DestClass: "usb", Action: "write",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Accepted != 1 || len(resp.Decisions) != 1 || resp.Decisions[0].Verdict != "block" {
		t.Fatalf("%#v", resp)
	}
}

func TestPostDLPEventsChunks(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			Events []domain.DLPEvent `json:"events"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Events) > 100 {
			t.Fatalf("batch too large %d", len(body.Events))
		}
		_ = json.NewEncoder(w).Encode(domain.DLPEventsResponse{Accepted: len(body.Events)})
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	evs := make([]domain.DLPEvent, 150)
	for i := range evs {
		evs[i] = domain.DLPEvent{Path: "p", DestClass: "usb", Action: "write"}
	}
	n, err := c.PostDLPEvents(context.Background(), "tok", evs)
	if err != nil {
		t.Fatal(err)
	}
	if n != 150 || calls != 2 {
		t.Fatalf("n=%d calls=%d", n, calls)
	}
}
