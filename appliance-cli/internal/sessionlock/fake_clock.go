package sessionlock

import "time"

// FakeClock is a mutable clock for tests.
type FakeClock struct {
	Current time.Time
}

func (f *FakeClock) Now() time.Time {
	if f.Current.IsZero() {
		return time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	}
	return f.Current
}

func (f *FakeClock) Advance(d time.Duration) {
	f.Current = f.Now().Add(d)
}
