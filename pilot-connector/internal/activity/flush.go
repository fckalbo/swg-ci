package activity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// minBatchInterval: at most one batch every 10 s (the appliance answers 429 above it).
const minBatchInterval = 10 * time.Second

// Flush sends at most one batch of unsent rows (at most 200 events and 256 KiB). The reconciler
// calls it only after a good ack and heartbeat, never on the tick that swapped the control-plane
// address, and only through the HTTPS client (design §3.7). A failed post commits nothing; the
// re-send carries the same event_id. Rows are removed only when the answer accounts for them all.
func (s *Sensor) Flush(ctx context.Context, post ports.ActivityPoster, deviceToken string) error {
	if post == nil {
		return nil
	}
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	if !s.policy.On || s.expired {
		s.mu.Unlock()
		return nil
	}
	now := s.cfg.Now()
	s.collapse.closeExpired(now)
	if now.Before(s.retryAt) || (!s.lastPost.IsZero() && now.Sub(s.lastPost) < minBatchInterval) {
		s.mu.Unlock()
		return nil
	}
	frames, err := s.loadLocked()
	if err != nil {
		s.mu.Unlock()
		return err
	}
	var kept []frame
	aged := map[string]bool{}
	for _, f := range frames {
		if s.tooOld(f.ev.OccurredAt, now) {
			aged[f.ev.EventID] = true
			s.counters.DroppedAge++
			continue
		}
		kept = append(kept, f)
	}
	if len(aged) > 0 {
		if err := s.commitLocked(aged); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	if len(kept) == 0 {
		s.mu.Unlock()
		return nil
	}
	batch := domain.ActivityBatch{V: 1, SentAt: stamp(now), BootID: s.cfg.BootID, Sensor: s.counters}
	head, _ := json.Marshal(batch)
	size := len(head)
	for _, f := range kept {
		if len(batch.Events) == MaxBatchEvents {
			break
		}
		ev, _ := json.Marshal(f.ev)
		if size+len(ev)+1 > MaxBatchBytes {
			break
		}
		size += len(ev) + 1
		batch.Events = append(batch.Events, f.ev)
	}
	if len(batch.Events) == 0 {
		s.mu.Unlock()
		return fmt.Errorf("activity: a spooled row is larger than a batch")
	}
	s.lastPost = now
	s.mu.Unlock()

	ans, err := post.PostActivityEvents(ctx, deviceToken, batch)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		var pe *domain.ActivityPostError
		if errors.As(err, &pe) && pe.Status == 429 {
			wait := pe.RetryAfter
			if wait <= 0 {
				wait = time.Minute
			}
			s.retryAt = now.Add(wait)
		}
		return err
	}
	if ans.Accepted < 0 || ans.Duplicates < 0 || ans.RefusedNotEnabled < 0 ||
		ans.Accepted+ans.Duplicates+ans.RefusedNotEnabled != len(batch.Events) {
		return fmt.Errorf("activity: the appliance counted %d of %d rows; nothing removed", ans.Accepted+ans.Duplicates+ans.RefusedNotEnabled, len(batch.Events))
	}
	if !s.policy.On {
		return nil // switched off while the batch was in flight: the spool is already gone
	}
	sent := make(map[string]bool, len(batch.Events))
	for _, ev := range batch.Events {
		sent[ev.EventID] = true
	}
	return s.commitLocked(sent)
}
