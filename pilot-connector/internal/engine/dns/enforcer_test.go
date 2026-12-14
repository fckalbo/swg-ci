package dns

import (
	"context"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

func TestApplyNoneClearsObservedNRPT(t *testing.T) {
	mode := "nrpt"
	e := &Enforcer{
		ApplyHook: func(dns domain.DNSPolicy) error {
			if dns.Mode != "none" {
				t.Fatalf("mode=%s", dns.Mode)
			}
			mode = "none"
			return nil
		},
		ObserveHook: func() (string, error) { return mode, nil },
	}
	got, err := e.Observe(context.Background())
	if err != nil || got != "nrpt" {
		t.Fatalf("pre-apply %s %v", got, err)
	}
	if err := e.Apply(context.Background(), domain.DNSPolicy{Mode: "none"}); err != nil {
		t.Fatal(err)
	}
	got, err = e.Observe(context.Background())
	if err != nil || got != "none" {
		t.Fatalf("post-apply %s %v", got, err)
	}
}
