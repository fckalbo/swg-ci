package activity

import (
	"sync"
	"testing"
	"time"
	"unsafe"
)

// AS-5 ring buffer between the trace callback and the enrichment worker (synthetic slots).

func TestTheRingIsBoundedAndCountsOverflow(t *testing.T) {
	r := newStartRing(4)
	for i := 0; i < 10; i++ {
		r.push(&startSlot{pid: uint32(i)})
	}
	if n := r.takeOverflow(); n != 6 {
		t.Fatalf("overflow %d, want 6", n)
	}
	if n := r.takeOverflow(); n != 0 {
		t.Fatalf("overflow taken twice: %d", n)
	}
	var s startSlot
	for want := uint32(0); want < 4; want++ {
		if !r.pop(&s) || s.pid != want {
			t.Fatalf("pop: pid %d, want %d", s.pid, want)
		}
	}
	if r.pop(&s) {
		t.Fatal("popped from an empty ring")
	}
	if len(r.slots) != 4 {
		t.Fatalf("the ring grew to %d", len(r.slots))
	}
}

func TestTheDefaultRingFitsTheMemoryBudget(t *testing.T) {
	r := newStartRing(ringSlots)
	if size := len(r.slots) * int(unsafe.Sizeof(startSlot{})); size > 4<<20 {
		t.Fatalf("ring %d bytes", size)
	}
}

// Nobody reads the ring: the producer still never blocks.
func TestTheProducerNeverBlocks(t *testing.T) {
	r := newStartRing(8)
	done := make(chan struct{})
	go func() {
		s := &startSlot{}
		for i := 0; i < 100000; i++ {
			r.push(s)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the producer blocked")
	}
	if n := r.takeOverflow(); n != 100000-8 {
		t.Fatalf("overflow %d", n)
	}
}

func TestOneProducerOneConsumerLoseNothingThatFits(t *testing.T) {
	r := newStartRing(64)
	const n = 20000
	var wg sync.WaitGroup
	wg.Add(1)
	got := 0
	go func() {
		defer wg.Done()
		var s startSlot
		next := uint32(0)
		for got+int(r.overflow.Load()) < n {
			select {
			case <-r.wake:
			case <-time.After(time.Millisecond):
			}
			for r.pop(&s) {
				if s.pid < next {
					t.Errorf("out of order: %d after %d", s.pid, next)
				}
				next = s.pid + 1
				got++
			}
		}
	}()
	s := &startSlot{}
	for i := 0; i < n; i++ {
		s.pid = uint32(i)
		r.push(s)
	}
	wg.Wait()
	if got+int(r.takeOverflow()) != n {
		t.Fatalf("got %d", got)
	}
}
