package pin_test

import (
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// Concurrent Accepts of different kinds must not lose a kind's high-water mark when each
// caller uses its own CounterStore value (review P3: process-wide mutex).
func TestConcurrentAcceptDifferentKinds(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	kinds := []string{
		pin.KindTrustV2,
		pin.KindSoftwareV2,
		pin.KindControlPlaneV2,
		pin.KindTrustNextV2,
	}
	const steps = 80
	var wg sync.WaitGroup
	errCh := make(chan error, len(kinds))
	for i, kind := range kinds {
		wg.Add(1)
		go func(kind string, base int64) {
			defer wg.Done()
			for c := int64(1); c <= steps; c++ {
				// Fresh value per call — mutex must be process-wide, not per instance.
				if err := (&pin.CounterStore{}).Accept(kind, base+c); err != nil {
					errCh <- err
					return
				}
			}
		}(kind, int64(i*1000))
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	store := &pin.CounterStore{}
	for i, kind := range kinds {
		want := int64(i*1000 + steps)
		if got := store.Last(kind); got != want {
			t.Fatalf("kind %s high-water=%d want %d (lost under concurrent Accept)", kind, got, want)
		}
	}
}
