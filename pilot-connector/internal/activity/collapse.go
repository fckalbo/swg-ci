package activity

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Collapse, storms and hourly caps (design §3.6). Rows stay in memory while their window is open
// and reach the spool when it closes. The collapser runs under the sensor's lock.

const (
	collapseWindow = 10 * time.Minute
	stormWindow    = 60 * time.Second
	stormStarts    = 30
	stormLength    = 10 * time.Minute
)

const timeLayout = "2006-01-02T15:04:05.000Z"

func stamp(t time.Time) string { return t.UTC().Format(timeLayout) }

type openRow struct {
	ev      domain.ActivityEvent
	first   time.Time
	closeAt time.Time
}

type collapser struct {
	s          *Sensor
	open       map[string]*openRow
	starts     map[string][]time.Time
	stormUntil map[string]time.Time
	hour       time.Time
	progRows   int
	fileRows   int
}

func newCollapser(s *Sensor) *collapser {
	c := &collapser{s: s}
	c.reset()
	return c
}

func (c *collapser) reset() {
	c.open = map[string]*openRow{}
	c.starts = map[string][]time.Time{}
	c.stormUntil = map[string]time.Time{}
}

func who(r Raw) string { return strings.ToUpper(r.UserSID) + "|" + strconv.Itoa(r.SessionID) }

func (c *collapser) add(r Raw) {
	at := r.At.UTC()
	if h := at.Truncate(time.Hour); !h.Equal(c.hour) && h.After(c.hour) {
		c.hour, c.progRows, c.fileRows = h, 0, 0
	}
	if r.Kind == KindProgramStart {
		c.addProgram(r, at)
		return
	}
	c.addFile(r, at)
}

func (c *collapser) addProgram(r Raw, at time.Time) {
	pk := who(r) + "|" + strings.ToLower(r.Program.Path)
	recent := c.starts[pk][:0:0]
	for _, t := range c.starts[pk] {
		if at.Sub(t) < stormWindow {
			recent = append(recent, t)
		}
	}
	c.starts[pk] = append(recent, at)

	stormKey := "s|" + pk
	if until, ok := c.stormUntil[pk]; ok && at.Before(until) {
		if row := c.open[stormKey]; row != nil {
			c.bump(row, at)
			c.s.counters.StormCollapsed++
			return
		}
	}
	if len(c.starts[pk]) > stormStarts {
		until := at.Add(stormLength)
		c.stormUntil[pk] = until
		// The rows of this program still open become the storm's one summary row.
		var row *openRow
		for k, o := range c.open {
			if strings.HasPrefix(k, "p|"+pk+"|") || k == "hp|"+pk {
				if row == nil {
					row = o
				} else {
					row.ev.Count += o.ev.Count
					if o.first.Before(row.first) {
						row.first, row.ev.OccurredAt = o.first, o.ev.OccurredAt
					}
				}
				delete(c.open, k)
			}
		}
		if row == nil {
			row = c.newRow(r, at, until)
		} else {
			c.bump(row, at)
		}
		row.ev.Storm, row.closeAt = true, until
		c.retire(stormKey, at)
		c.open[stormKey] = row
		c.s.counters.StormCollapsed++
		return
	}

	key := "p|" + pk + "|" + strings.ToLower(r.Program.SHA256)
	if row := c.open[key]; row != nil && at.Before(row.closeAt) {
		c.bump(row, at)
		return
	}
	if c.progRows < MaxProgramRowsPerHour {
		c.progRows++
		c.retire(key, at)
		c.open[key] = c.newRow(r, at, at.Add(collapseWindow))
		return
	}
	// Above the hourly cap: one summary row per program per hour, "not itemised".
	hk := "hp|" + pk
	if row := c.open[hk]; row != nil && at.Before(row.closeAt) {
		c.bump(row, at)
		return
	}
	c.retire(hk, at)
	row := c.newRow(r, at, at.Add(collapseWindow))
	row.ev.Storm = true
	c.open[hk] = row
}

func (c *collapser) addFile(r Raw, at time.Time) {
	f := r.File
	key := "f|" + who(r) + "|" + strings.ToLower(f.Path) + "|" + strings.ToLower(f.SHA256) + "|" + f.DestClass + "|" + f.DestLabel
	if row := c.open[key]; row != nil && at.Before(row.closeAt) {
		c.bump(row, at)
		return
	}
	if c.fileRows < MaxFileRowsPerHour {
		c.fileRows++
		c.retire(key, at)
		c.open[key] = c.newRow(r, at, at.Add(collapseWindow))
		return
	}
	// Above the hourly cap: one summary row per destination per hour. It names no file.
	hk := "hf|" + who(r) + "|" + r.Kind + "|" + f.DestClass + "|" + f.DestLabel
	if row := c.open[hk]; row != nil && at.Before(row.closeAt) {
		c.bump(row, at)
		return
	}
	sum := Raw{Kind: r.Kind, At: at, SessionID: r.SessionID, UserSID: r.UserSID, UserAccount: r.UserAccount,
		File: &domain.ActivityFile{HashStatus: "unavailable", DestClass: f.DestClass, DestLabel: f.DestLabel, UserConfidence: f.UserConfidence}}
	c.retire(hk, at)
	row := c.newRow(sum, at, at.Add(collapseWindow))
	row.ev.Storm = true
	c.open[hk] = row
}

func (c *collapser) newRow(r Raw, at, closeAt time.Time) *openRow {
	c.s.seq++
	return &openRow{
		first:   at,
		closeAt: closeAt,
		ev: domain.ActivityEvent{
			EventID: c.s.cfg.NewID(), Seq: c.s.seq, Kind: r.Kind,
			OccurredAt: stamp(at), LastAt: stamp(at), Count: 1,
			UserSID: r.UserSID, UserAccount: r.UserAccount, SessionID: r.SessionID,
			Program: r.Program, File: r.File,
		},
	}
}

// retire spools the row stored under key when its window has closed, before a new row takes the key.
func (c *collapser) retire(key string, at time.Time) {
	if row := c.open[key]; row != nil && !at.Before(row.closeAt) {
		delete(c.open, key)
		c.s.appendLocked(row.ev, at)
	}
}

func (c *collapser) bump(row *openRow, at time.Time) {
	row.ev.Count++
	if at.After(row.first) {
		row.ev.LastAt = stamp(at)
	}
}

// closeExpired moves the rows whose window has closed to the spool, oldest first.
func (c *collapser) closeExpired(now time.Time) {
	var done []*openRow
	for k, row := range c.open {
		if !now.Before(row.closeAt) {
			done = append(done, row)
			delete(c.open, k)
		}
	}
	sort.Slice(done, func(i, j int) bool {
		if !done[i].first.Equal(done[j].first) {
			return done[i].first.Before(done[j].first)
		}
		return done[i].ev.Seq < done[j].ev.Seq
	})
	for _, row := range done {
		c.s.appendLocked(row.ev, now)
	}
	for pk, until := range c.stormUntil {
		if !now.Before(until) {
			delete(c.stormUntil, pk)
		}
	}
	for pk, ts := range c.starts {
		if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= stormWindow {
			delete(c.starts, pk)
		}
	}
}

// closeAll moves every open row to the spool now (expiry: keep what was collected).
func (c *collapser) closeAll(now time.Time) {
	for _, row := range c.open {
		row.closeAt = now
	}
	c.closeExpired(now)
}

// discard drops every open row (off) and returns how many there were.
func (c *collapser) discard() int {
	n := len(c.open)
	c.reset()
	return n
}
