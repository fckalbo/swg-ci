package breakglass

import (
	"bytes"
	"os"
	"strings"
)

// AuditSSHLoginsFromJournal records new amastan-support SSH logins from the
// journal (ssh.service). It keeps a real journal cursor between runs; it used
// to store the last matching log line as the "cursor", so every later
// `journalctl --after-cursor` failed and no further login was recorded.
func AuditSSHLoginsFromJournal() error {
	if ResolveSSHControlLog() != "" {
		return nil
	}
	cursorPath := ResolveJournalStatePath()
	cursor := ""
	if raw, err := os.ReadFile(cursorPath); err == nil {
		cursor = strings.TrimSpace(string(raw))
		if !strings.HasPrefix(cursor, "s=") { // old format (a log line): start over
			cursor = ""
		}
	}
	args := []string{"-u", "ssh.service", "-o", "short-iso", "--no-pager", "-q", "--show-cursor"}
	if cursor != "" {
		args = append(args, "--after-cursor", cursor)
	} else {
		args = append(args, "-n", "200")
	}
	out, err := execFixed(resolveJournalctl(), args...).Output()
	if err != nil {
		// journalctl missing or ssh unit absent — not fatal on a fresh image.
		return nil
	}
	events, next := parseSSHJournal(string(out))
	for _, e := range events {
		_ = AuditAppend(e)
	}
	if next != "" && next != cursor {
		_ = os.MkdirAll(ResolveStateDir(), 0o750)
		_ = os.WriteFile(cursorPath, []byte(next+"\n"), 0o600)
	}
	return nil
}

// parseSSHJournal returns one audit event per accepted amastan-support login
// and the journal cursor printed by --show-cursor ("" when none).
func parseSSHJournal(out string) (events []string, cursor string) {
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if c, ok := strings.CutPrefix(ln, "-- cursor: "); ok {
			cursor = strings.TrimSpace(c)
			continue
		}
		if !ParseJournalLineForTest(ln) {
			continue
		}
		ev := "support-ssh-login"
		f := strings.Fields(ln)
		for i, w := range f {
			switch {
			case w == "from" && i+1 < len(f):
				ev += " from=" + safeAuditToken(f[i+1])
			case strings.HasPrefix(w, "SHA256:"):
				ev += " key=" + safeAuditToken(w)
			}
		}
		events = append(events, ev)
	}
	return events, cursor
}

func safeAuditToken(s string) string {
	s = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// JournalctlAvailable is used by tests.
func JournalctlAvailable() bool {
	_, err := os.Stat(resolveJournalctl())
	return err == nil
}

// ParseJournalLineForTest extracts accept lines (test helper).
func ParseJournalLineForTest(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(line, "amastan-support") && strings.Contains(low, "accepted") && strings.Contains(low, "ssh")
}

var journalTestHook func([]byte) error

func runJournalctlOutput(out []byte) {
	for _, ln := range strings.Split(string(out), "\n") {
		if ParseJournalLineForTest(ln) {
			_ = AuditAppend("support-ssh-login")
		}
	}
}

func auditSSHFromBytes(out []byte) {
	if journalTestHook != nil {
		_ = journalTestHook(out)
		return
	}
	runJournalctlOutput(out)
}

// AuditSSHLoginsFromBytes is for unit tests without journalctl.
func AuditSSHLoginsFromBytes(out []byte) {
	auditSSHFromBytes(out)
}

func runJournalCommand(args ...string) ([]byte, error) {
	cmd := execFixed(resolveJournalctl(), args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	return cmd.Output()
}
