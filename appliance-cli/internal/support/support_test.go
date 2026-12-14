package support

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

type fakeRoot struct {
	open  bool
	audit []string
	execs []string
}

func (f *fakeRoot) root() *Root {
	return &Root{
		Exec: func(_ context.Context, out io.Writer, name string, args ...string) error {
			f.execs = append(f.execs, name+" "+strings.Join(args, " "))
			if name == binDocker && len(args) > 0 && args[0] == "ps" && args[len(args)-1] == "{{.Names}}" {
				_, _ = io.WriteString(out, "amastan-sidecar-a-1\namastan-envoy-a-1\n")
			}
			return nil
		},
		Window:    func(time.Time) (bool, error) { return f.open, nil },
		Audit:     func(e string) error { f.audit = append(f.audit, e); return nil },
		AuditTail: func(int) ([]string, error) { return []string{"a", "b"}, nil },
		Project:   func() string { return "amastan" },
		Now:       time.Now,
	}
}

func TestValidate(t *testing.T) {
	ok := [][]string{{"status"}, {"logs", "amastan-sidecar-a-1"}, {"journal", "amastan-stack.service"}, {"journal", "docker.service"}, {"restart-stack"}}
	for _, w := range ok {
		if _, _, err := Validate(w); err != nil {
			t.Errorf("%v: %v", w, err)
		}
	}
	bad := [][]string{
		nil, {"bash"}, {"status", "x"}, {"logs"}, {"logs", "a", "b"}, {"logs", "../etc"}, {"logs", "-f"},
		{"logs", "x;id"}, {"journal", "sshd.service"}, {"journal", "amastan-x.service;id"}, {"journal", "-u"},
		{"internal-sftp"}, {"scp", "-t", "/"},
	}
	for _, w := range bad {
		if _, _, err := Validate(w); err == nil {
			t.Errorf("%v accepted", w)
		}
	}
}

func TestParseNumbers(t *testing.T) {
	if got := Parse(" 3  amastan-envoy-a-1 "); strings.Join(got, " ") != "logs amastan-envoy-a-1" {
		t.Fatalf("got %v", got)
	}
	if got := Parse("99"); got[0] != "99" {
		t.Fatalf("out of range number mapped: %v", got)
	}
}

func TestRootRefusesWithoutWindow(t *testing.T) {
	f := &fakeRoot{open: false}
	err := f.root().Run([]string{"status"}, io.Discard)
	if !errors.Is(err, ErrNoWindow) {
		t.Fatalf("err=%v", err)
	}
	if len(f.execs) != 0 {
		t.Fatalf("ran %v without a window", f.execs)
	}
	if len(f.audit) != 1 || f.audit[0] != "support-cmd-refused:no-window status" {
		t.Fatalf("audit=%v", f.audit)
	}
}

func TestRootAuditsAndRuns(t *testing.T) {
	f := &fakeRoot{open: true}
	if err := f.root().Run([]string{"restart", "amastan-sidecar-a-1"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.audit, "|") != "support-cmd:restart amastan-sidecar-a-1|support-cmd-ok:restart amastan-sidecar-a-1" {
		t.Fatalf("audit=%v", f.audit)
	}
	if last := f.execs[len(f.execs)-1]; last != binDocker+" restart amastan-sidecar-a-1" {
		t.Fatalf("exec=%v", f.execs)
	}
	// A container outside the Amastan project is refused before anything runs.
	f = &fakeRoot{open: true}
	if err := f.root().Run([]string{"logs", "someone-else"}, io.Discard); err == nil {
		t.Fatal("foreign container accepted")
	}
	if len(f.audit) != 1 || !strings.HasPrefix(f.audit[0], "support-cmd-refused:unknown-container") {
		t.Fatalf("audit=%v", f.audit)
	}
	// Unknown actions are refused and recorded (without echoing the input).
	f = &fakeRoot{open: true}
	if err := f.root().Run([]string{"bash", "-i"}, io.Discard); err == nil {
		t.Fatal("bash accepted")
	}
	if len(f.execs) != 0 || f.audit[0] != "support-cmd-refused:invalid bash" {
		t.Fatalf("execs=%v audit=%v", f.execs, f.audit)
	}
}

func TestRootRefusesWhenAuditFails(t *testing.T) {
	f := &fakeRoot{open: true}
	r := f.root()
	r.Audit = func(string) error { return errors.New("read-only") }
	if err := r.Run([]string{"status"}, io.Discard); err == nil {
		t.Fatal("ran without an audit line")
	}
	if len(f.execs) != 0 {
		t.Fatalf("execs=%v", f.execs)
	}
}

func TestAuditWordAndLoginScan(t *testing.T) {
	if got := auditWord([]string{"a b\nc\x7f" + strings.Repeat("x", 50)}); strings.ContainsAny(got, " \n\x7f") || len(got) != 40 {
		t.Fatalf("auditWord=%q", got)
	}
	f := &fakeRoot{open: true}
	r := f.root()
	scans := 0
	r.ScanLogins = func() error { scans++; return nil }
	_ = r.Run([]string{"status"}, io.Discard)
	if scans != 1 {
		t.Fatalf("scans=%d", scans)
	}
}

func TestCappedWriter(t *testing.T) {
	var b bytes.Buffer
	c := &cappedWriter{w: &b, left: 5}
	n, err := c.Write([]byte("0123456789"))
	if err != nil || n != 10 || b.String() != "01234" || !c.cut {
		t.Fatalf("n=%d err=%v out=%q cut=%v", n, err, b.String(), c.cut)
	}
}

func TestMenuConfirmsChanges(t *testing.T) {
	var calls []string
	var out bytes.Buffer
	m := &Menu{
		In:  strings.NewReader("1\nrestart-stack\nno\nrestart-stack\nyes\nbash\nq\n"),
		Out: &out,
		Call: func(w []string, _ io.Writer) error {
			calls = append(calls, strings.Join(w, " "))
			return nil
		},
	}
	if code := m.Loop(); code != 0 {
		t.Fatalf("code=%d", code)
	}
	// The refused "bash" is forwarded too, so the root side records the attempt.
	if strings.Join(calls, ",") != "status,restart-stack,bash" {
		t.Fatalf("calls=%v", calls)
	}
	if !strings.Contains(out.String(), "not a shell") || !strings.Contains(out.String(), `unknown action "bash"`) {
		t.Fatalf("out:\n%s", out.String())
	}
}

func TestCommandFor(t *testing.T) {
	cases := []struct {
		orig string
		argv []string
		want string
	}{
		{"status", []string{"amastan-support-menu", "-c", MenuBin}, "status"},
		{"", []string{"amastan-support-menu", "-c", MenuBin}, ""},
		{"", []string{"-amastan-support-menu"}, ""},
		{"", []string{"amastan-support-menu", "-c", "id; bash"}, "id; bash"}, // then refused by Validate
	}
	for _, c := range cases {
		if got := commandFor(c.orig, c.argv); got != c.want {
			t.Errorf("%q %v: got %q want %q", c.orig, c.argv, got, c.want)
		}
	}
	var forwarded []string
	m := &Menu{Out: io.Discard, Call: func(w []string, _ io.Writer) error { forwarded = w; return errors.New("refused") }}
	if code := m.RunOnce("id; bash"); code != 2 {
		t.Fatalf("code=%d", code)
	}
	if strings.Join(forwarded, " ") != "id; bash" {
		t.Fatalf("refused command not forwarded for the record: %v", forwarded)
	}
	forwarded = nil
	if code := m.RunOnce(strings.Repeat("a ", 9)); code != 2 || forwarded != nil {
		t.Fatalf("over-long command forwarded: %v", forwarded)
	}
}
