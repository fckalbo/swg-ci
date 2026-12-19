package pin

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Freshness is the anti-replay fields inside the v2 signing form (F-115).
// A counter equal to the high-water is accepted (heartbeat re-delivery); only a lower
// counter is refused. IssuedAt is RFC3339 UTC and is covered by the signature
// (not checked for clock skew).
type Freshness struct {
	Counter  int64
	IssuedAt string
}

// ErrStaleCounter is returned when a signed entry's counter is below the last accepted.
type ErrStaleCounter struct {
	Kind     string
	Got      int64
	Accepted int64
}

func (e *ErrStaleCounter) Error() string {
	return fmt.Sprintf("%s:stale_counter (got %d, accepted %d)", e.Kind, e.Got, e.Accepted)
}

// ErrOldForm is returned when the agent has already accepted the new signing form for a kind
// and a legacy (no-counter) signature is presented (F-115: no format downgrade).
type ErrOldForm struct {
	Kind string
}

func (e *ErrOldForm) Error() string {
	return e.Kind + ":old_form"
}

// ErrBadIssuedAt is returned when the new form carries a missing or unparseable issued_at.
type ErrBadIssuedAt struct {
	Kind string
}

func (e *ErrBadIssuedAt) Error() string {
	return e.Kind + ":bad_issued_at"
}

// ParseIssuedAt accepts RFC3339 / RFC3339Nano.
func ParseIssuedAt(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("empty")
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

// CheckFreshness enforces F-115 against the highest counter already accepted for kind.
// lastAccepted is 0 when nothing of the v2 form has been accepted yet (legacy still allowed).
func CheckFreshness(kind string, fresh Freshness, lastAccepted int64) error {
	if fresh.Counter <= 0 {
		if lastAccepted > 0 {
			return &ErrOldForm{Kind: kind}
		}
		return nil
	}
	if _, err := ParseIssuedAt(fresh.IssuedAt); err != nil {
		return &ErrBadIssuedAt{Kind: kind}
	}
	// Equal is accepted so the same desired state can be re-delivered every heartbeat;
	// only a strictly lower counter is refused.
	if fresh.Counter < lastAccepted {
		return &ErrStaleCounter{Kind: kind, Got: fresh.Counter, Accepted: lastAccepted}
	}
	return nil
}

// FormatCounter is the decimal form written into canonical JSON (no quotes).
func FormatCounter(n int64) string {
	return strconv.FormatInt(n, 10)
}
