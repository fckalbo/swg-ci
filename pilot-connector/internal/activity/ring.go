package activity

import (
	"sync"
	"sync/atomic"
)

// ringSlots bounds the program starts waiting for the enrichment worker: 512 slots of about
// 4 KiB, allocated once per trace session (about 2 MiB, inside the 25 MiB budget of design §3.11).
const ringSlots = 512

// startRing is a bounded ring between the trace callback (the one producer) and the enrichment
// worker (the one consumer). The producer never blocks and never allocates: when the ring is
// full the event is counted in overflow and dropped.
type startRing struct {
	mu       sync.Mutex
	slots    []startSlot
	head     int // next slot to pop
	n        int // slots in use
	overflow atomic.Int64
	wake     chan struct{} // one pending wake-up for the worker
}

func newStartRing(size int) *startRing {
	return &startRing{slots: make([]startSlot, size), wake: make(chan struct{}, 1)}
}

// push copies s into the ring, or counts it lost when the ring is full.
func (r *startRing) push(s *startSlot) bool {
	r.mu.Lock()
	if r.n == len(r.slots) {
		r.mu.Unlock()
		r.overflow.Add(1)
		return false
	}
	r.slots[(r.head+r.n)%len(r.slots)] = *s
	r.n++
	r.mu.Unlock()
	select {
	case r.wake <- struct{}{}:
	default:
	}
	return true
}

// pop copies the oldest slot into out.
func (r *startRing) pop(out *startSlot) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n == 0 {
		return false
	}
	*out = r.slots[r.head]
	r.head = (r.head + 1) % len(r.slots)
	r.n--
	return true
}

// takeOverflow returns the events dropped since the last call.
func (r *startRing) takeOverflow() int64 { return r.overflow.Swap(0) }
