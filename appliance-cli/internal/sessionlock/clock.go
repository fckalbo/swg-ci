package sessionlock

import "time"

// Clock supplies wall time (fake implementations are used in tests).
type Clock interface {
	Now() time.Time
}

// SystemClock reads the real wall clock.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
