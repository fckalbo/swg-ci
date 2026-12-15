package tasks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// LoadHostDir reads *.json task records from dir (best-effort).
func LoadHostDir(dir string) ([]Record, int) {
	if dir == "" {
		dir = DefaultHostDir
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0
	}
	var out []Record
	skipped := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			skipped++
			continue
		}
		var rec Record
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ID == "" {
			skipped++
			continue
		}
		if rec.Source == "" {
			rec.Source = "host"
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		ai := out[i].State == StateRunning || out[i].State == StateWaiting
		aj := out[j].State == StateRunning || out[j].State == StateWaiting
		if ai != aj {
			return ai
		}
		return out[i].StartedAt.After(out[j].StartedAt)
	})
	return out, skipped
}

func Filter(recs []Record, state, since, mine, user string) []Record {
	var cutoff time.Time
	switch strings.ToLower(since) {
	case "24h":
		cutoff = time.Now().UTC().Add(-24 * time.Hour)
	case "7d":
		cutoff = time.Now().UTC().Add(-7 * 24 * time.Hour)
	case "30d":
		cutoff = time.Now().UTC().Add(-30 * 24 * time.Hour)
	}
	out := make([]Record, 0, len(recs))
	for _, r := range recs {
		if state != "" && string(r.State) != state {
			continue
		}
		if !cutoff.IsZero() && !r.StartedAt.IsZero() && r.StartedAt.Before(cutoff) {
			continue
		}
		if mine == "true" || mine == "1" {
			if r.StartedBy != user {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}
