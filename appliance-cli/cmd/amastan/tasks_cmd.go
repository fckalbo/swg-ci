package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/tasks"
	"github.com/spf13/cobra"
)

func addTasksCommand(root *cobra.Command, setExit func(int)) {
	var (
		asJSON bool
		state  string
		since  string
		mine   bool
		dir    string
	)
	cmd := &cobra.Command{
		Use:   "tasks",
		Short: "List long-running appliance tasks",
		Run: func(c *cobra.Command, _ []string) {
			setExit(runTasksList(c.OutOrStdout(), c.ErrOrStderr(), dir, state, since, mine, asJSON))
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print task records as JSON")
	cmd.Flags().StringVar(&state, "state", "", "running|waiting|failed|done|cancelled")
	cmd.Flags().StringVar(&since, "since", "", "24h|7d|30d")
	cmd.Flags().BoolVar(&mine, "mine", false, "only tasks started by this user")
	cmd.Flags().StringVar(&dir, "dir", tasks.DefaultHostDir, "host task directory")

	var showJSON bool
	var showDir string
	show := &cobra.Command{
		Use:   "show ID",
		Short: "Show one task (panel form)",
		Args:  cobra.ExactArgs(1),
		Run: func(c *cobra.Command, args []string) {
			setExit(runTasksShow(c.OutOrStdout(), c.ErrOrStderr(), showDir, args[0], showJSON))
		},
	}
	show.Flags().BoolVar(&showJSON, "json", false, "print the record as JSON")
	show.Flags().StringVar(&showDir, "dir", tasks.DefaultHostDir, "host task directory")

	var followDir string
	follow := &cobra.Command{
		Use:   "follow ID",
		Short: "Follow a task until it ends (line form)",
		Args:  cobra.ExactArgs(1),
		Run: func(c *cobra.Command, args []string) {
			setExit(runTasksFollow(c.OutOrStdout(), c.ErrOrStderr(), followDir, args[0]))
		},
	}
	follow.Flags().StringVar(&followDir, "dir", tasks.DefaultHostDir, "host task directory")

	cmd.AddCommand(show, follow)
	root.AddCommand(cmd)
}

func mergeTaskLists(host, side []tasks.Record) []tasks.Record {
	seen := map[string]struct{}{}
	out := make([]tasks.Record, 0, len(host)+len(side))
	for _, r := range side {
		if r.ID == "" {
			continue
		}
		seen[r.ID] = struct{}{}
		out = append(out, r)
	}
	for _, r := range host {
		if _, ok := seen[r.ID]; ok {
			continue
		}
		out = append(out, r)
	}
	return out
}

func runTasksList(stdout, stderr io.Writer, dir, state, since string, mine, asJSON bool) int {
	recs, _ := tasks.LoadHostDir(dir)
	user := os.Getenv("USER")
	mineFlag := ""
	if mine {
		mineFlag = "true"
	}
	recs = tasks.Filter(recs, state, since, mineFlag, user)

	side := tasks.FetchSidecarTasks(state, since, mine, nil)
	if !side.Known {
		fmt.Fprintln(stderr, side.Message)
	} else {
		recs = mergeTaskLists(recs, side.Records)
		recs = tasks.Filter(recs, state, since, mineFlag, user)
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(recs)
		return 0
	}
	fmt.Fprintf(stdout, "%-10s %-10s %-28s %-12s %-12s %-9s %s\n",
		"ID", "STATE", "TASK", "STARTED BY", "STARTED", "ELAPSED", "PROGRESS")
	now := time.Now().UTC()
	for _, r := range recs {
		title := r.Kind
		if r.Title.Key != "" {
			title = r.Title.Key
		}
		if len(title) > 28 {
			title = title[:27] + "…"
		}
		started := r.StartedAt.Local().Format("2006-01-02 15:04")
		elapsed := "—"
		if !r.StartedAt.IsZero() {
			end := now
			if r.EndedAt != nil {
				end = *r.EndedAt
			}
			d := end.Sub(r.StartedAt)
			elapsed = fmt.Sprintf("%02d:%02d", int(d.Minutes()), int(d.Seconds())%60)
			if r.State == tasks.StateDone || r.State == tasks.StateFailed || r.State == tasks.StateCancelled {
				elapsed = "took " + elapsed
			}
		}
		progress := ""
		if r.Measure != nil && r.Measure.Total != nil {
			if pct := tasks.ProgressPct(*r.Measure, r.State); pct != nil {
				progress = fmt.Sprintf("%.0f of %.0f (%d%%)", r.Measure.Done, *r.Measure.Total, *pct)
			}
		} else if len(r.Steps) >= 2 {
			progress = fmt.Sprintf("step %d of %d", tasks.CurrentStepIndex(r.Steps), len(r.Steps))
		}
		fmt.Fprintf(stdout, "%-10s %-10s %-28s %-12s %-12s %-9s %s\n",
			r.ID, r.State, title, r.StartedBy, started, elapsed, progress)
	}
	return 0
}

func findTask(dir, id string) (tasks.Record, bool) {
	recs, _ := tasks.LoadHostDir(dir)
	for _, r := range recs {
		if r.ID == id {
			return r, true
		}
	}
	side := tasks.FetchSidecarTasks("", "", false, nil)
	if side.Known {
		for _, r := range side.Records {
			if r.ID == id {
				return r, true
			}
		}
	}
	return tasks.Record{}, false
}

func runTasksShow(stdout, stderr io.Writer, dir, id string, asJSON bool) int {
	rec, ok := findTask(dir, id)
	if !ok {
		fmt.Fprintf(stderr, "task not found: %s\n", id)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rec)
		return 0
	}
	fmt.Fprintln(stdout, tasks.RenderJournal(rec, "en"))
	for i, st := range rec.Steps {
		name := st.NameKey
		if name == "" && st.Name != nil {
			name = st.Name.Key
		}
		fmt.Fprintf(stdout, "  %d. [%s] %s\n", i+1, st.State, name)
	}
	if rec.Error != nil {
		if rec.Error.Next != nil {
			fmt.Fprintf(stdout, "next: %s\n", rec.Error.Next.Key)
		}
		if rec.Error.LogPath != "" {
			fmt.Fprintf(stdout, "log: %s\n", rec.Error.LogPath)
		}
		if rec.Error.Detail != "" {
			fmt.Fprintf(stdout, "error: %s\n", rec.Error.Detail)
		}
	}
	return 0
}

func runTasksFollow(stdout, stderr io.Writer, dir, id string) int {
	deadline := time.Now().Add(2 * time.Hour)
	var last string
	for time.Now().Before(deadline) {
		rec, ok := findTask(dir, id)
		if !ok {
			fmt.Fprintf(stderr, "task not found: %s\n", id)
			return 3
		}
		line := tasks.RenderLine(rec, "en", false)
		if line != last {
			fmt.Fprintf(stdout, "\r%s", line)
			last = line
		}
		switch rec.State {
		case tasks.StateDone:
			fmt.Fprintln(stdout)
			fmt.Fprintln(stdout, tasks.RenderLine(rec, "en", true))
			return 0
		case tasks.StateFailed:
			fmt.Fprintln(stdout)
			return 1
		case tasks.StateCancelled:
			fmt.Fprintln(stdout)
			return 2
		}
		time.Sleep(time.Second)
	}
	fmt.Fprintln(stderr, "follow timed out")
	return 3
}
