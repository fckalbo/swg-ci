package activity

import (
	"context"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-7: what one session's tray is told (the health block over the pipe). Only that session:
// the PC state as this session sees it, whether it records, and its notice. Synthetic SIDs only.

func TestTrayViewIsOffWhenTheSensorIsOff(t *testing.T) {
	g := newRig(t)
	if v := g.s.TrayView(2); v.State != TrayOff || v.Notice != nil || v.Collecting || v.NoticePending {
		t.Fatalf("no block: %+v", v)
	}
	g.apply(offPolicy)
	if v := g.s.TrayView(2); v.State != TrayOff || v.Notice != nil || v.Collecting || v.NoticePending {
		t.Fatalf("on:false: %+v", v)
	}
}

// Armed with this user unlisted: the tray gets no notice and no line (HN-T03), and learns nothing
// about who else on the PC may be listed.
func TestTrayViewArmedForAnUnlistedUser(t *testing.T) {
	g := newRig(t)
	g.sess.list = []domain.SessionUser{{SID: sidOne, Account: acctOne, SessionID: 2}, {SID: sidTwo, Account: acctTwo, SessionID: 3}}
	g.apply(policyJSON([]string{sidTwo}, nil, 1))
	if !g.s.AckNotice(3, 1) {
		t.Fatal("ack for session 3 refused")
	}
	g.apply(policyJSON([]string{sidTwo}, nil, 1))
	v := g.s.TrayView(2)
	if v.State != TrayArmed || v.Notice != nil || v.Collecting || v.NoticePending {
		t.Fatalf("session 2 (unlisted) while session 3 records: %+v", v)
	}
	if v := g.s.TrayView(3); v.State != TrayOn || !v.Collecting {
		t.Fatalf("session 3: %+v", v)
	}
}

func TestTrayViewNoticePendingThenCollectingThenANewVersion(t *testing.T) {
	g := newRig(t)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	v := g.s.TrayView(2)
	if v.State != TrayOn || !v.NoticePending || v.Collecting || v.Notice == nil || v.Notice.Version != 1 ||
		v.Notice.Contact != "IT desk" || v.Notice.Lang != "en" || v.RetentionDays != 30 {
		t.Fatalf("before the ack: %+v", v)
	}
	if n, ok := g.s.PendingNotice(2); !ok || n != *v.Notice {
		t.Fatalf("PendingNotice %+v %v disagrees with the view", n, ok)
	}
	g.s.AckNotice(2, 1)
	v = g.s.TrayView(2)
	if v.State != TrayOn || v.NoticePending || !v.Collecting || v.Notice == nil || v.Notice.Version != 1 {
		t.Fatalf("after the ack: %+v", v)
	}
	if _, ok := g.s.PendingNotice(2); ok {
		t.Fatal("PendingNotice still pending after the ack")
	}
	g.apply(policyJSON([]string{sidOne}, nil, 2)) // the notice changed (contact, group, retention)
	if v := g.s.TrayView(2); !v.NoticePending || v.Collecting || v.Notice == nil || v.Notice.Version != 2 {
		t.Fatalf("a new notice version: %+v", v)
	}
}

// Tray closed: the session does not record and the view says so; tray back in the same session:
// recording resumes with no new ack while the notice is unchanged.
func TestTrayViewFollowsTheTray(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.trays.closed[2] = true
	if v := g.s.TrayView(2); v.State != TrayOn || v.Collecting || v.NoticePending {
		t.Fatalf("tray closed: %+v", v)
	}
	delete(g.trays.closed, 2)
	if v := g.s.TrayView(2); !v.Collecting || v.NoticePending {
		t.Fatalf("tray back: %+v", v)
	}
}

func TestTrayViewExpired(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.clock.Add(DefaultAuthExpiry + time.Minute)
	g.s.Apply(context.Background(), nil, false)
	if v := g.s.TrayView(2); v.State != TrayExpired || v.Notice != nil || v.Collecting || v.NoticePending {
		t.Fatalf("expired: %+v", v)
	}
}

// Session 0 and unknown sessions are never on.
func TestTrayViewForSessionZero(t *testing.T) {
	g := newRig(t)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	for _, id := range []int{0, -1, 9} {
		if v := g.s.TrayView(id); v.State != TrayArmed || v.Notice != nil || v.Collecting {
			t.Fatalf("session %d: %+v", id, v)
		}
	}
}
