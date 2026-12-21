//go:build linux

// Package linuxpolicytest gives tests a Linux host that is a temporary folder: a file-system root
// and a runner that plays nft, dconf, apt-config and systemctl from that folder. No test that uses
// it reads or writes the real /etc, loads a firewall rule or restarts a service (W7-LINUX L2).
package linuxpolicytest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
)

// Runner plays the system tools the Linux agent calls, against Root.
type Runner struct {
	Root string

	mu sync.Mutex
	// Missing tools are not on PATH (Has is false and Run fails as "not found").
	Missing map[string]bool
	// Fail makes a call whose "name arg..." line starts with the key fail with the value.
	Fail map[string]error
	// Calls is every call, as "name arg ...".
	Calls []string
	// table is the loaded "inet amastan_agent" table as nft would list it; "" = none.
	table string
	// scripts is every script given to "nft -f -".
	scripts []string
}

// New returns a host rooted in a temporary folder, its own temporary state folder, and the runner.
// Every tool is present until marked Missing.
func New(t testing.TB) (*linuxpolicy.Host, *Runner) {
	t.Helper()
	root := t.TempDir()
	r := &Runner{Root: root, Missing: map[string]bool{}, Fail: map[string]error{}}
	h := &linuxpolicy.Host{Root: root, StateDir: t.TempDir(), Run: r}
	return h, r
}

// Has reports whether name is on the fake PATH.
func (r *Runner) Has(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.Missing[name]
}

// Run plays the call.
func (r *Runner) Run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	r.Calls = append(r.Calls, line)
	if r.Missing[name] {
		return nil, fmt.Errorf("%s: executable file not found in $PATH", name)
	}
	for prefix, err := range r.Fail {
		if strings.HasPrefix(line, prefix) {
			return nil, err
		}
	}
	switch name {
	case "nft":
		return r.nft(stdin, args)
	case "dconf":
		if len(args) == 1 && args[0] == "update" {
			return nil, r.dconfUpdate()
		}
	case "apt-config":
		return r.aptConfigShell(args)
	case "systemctl":
		return nil, nil
	}
	return nil, fmt.Errorf("fake runner: unexpected call %q", line)
}

// CallsTo returns the calls whose line starts with prefix.
func (r *Runner) CallsTo(prefix string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, c := range r.Calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// Table is the loaded amastan table as nft lists it ("" for none).
func (r *Runner) Table() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.table
}

// LastScript is the last script given to "nft -f -" ("" for none).
func (r *Runner) LastScript() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.scripts) == 0 {
		return ""
	}
	return r.scripts[len(r.scripts)-1]
}

// SetTable replaces the live table text, as a local admin editing the rules would.
func (r *Runner) SetTable(text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.table = text
}

const tableHead = "table inet " + linuxpolicy.TableName

func (r *Runner) nft(stdin []byte, args []string) ([]byte, error) {
	joined := strings.Join(args, " ")
	switch {
	case joined == "-f -":
		script := string(stdin)
		r.scripts = append(r.scripts, script)
		if strings.Contains(script, "flush ruleset") {
			return nil, fmt.Errorf("fake nft: the agent must never flush the whole ruleset")
		}
		// The script declares, deletes and recreates our table in one transaction; what stays
		// loaded is its last block.
		i := strings.LastIndex(script, tableHead+" {")
		if i < 0 {
			return nil, fmt.Errorf("fake nft: no table block in script")
		}
		r.table = script[i:]
		return nil, nil
	case joined == "-s list table inet "+linuxpolicy.TableName:
		if r.table == "" {
			return nil, fmt.Errorf("Error: No such file or directory")
		}
		return []byte(r.table), nil
	case joined == "delete table inet "+linuxpolicy.TableName:
		if r.table == "" {
			return nil, fmt.Errorf("Error: No such file or directory")
		}
		r.table = ""
		return nil, nil
	}
	return nil, fmt.Errorf("fake nft: unexpected arguments %q", joined)
}

// dconfUpdate compiles each /etc/dconf/db/<name>.d folder into /etc/dconf/db/<name>, as dconf does.
func (r *Runner) dconfUpdate() error {
	dbDir := filepath.Join(r.Root, "etc", "dconf", "db")
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		return nil
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".d") {
			continue
		}
		var buf bytes.Buffer
		_ = filepath.Walk(filepath.Join(dbDir, e.Name()), func(p string, info os.FileInfo, err error) error {
			if err == nil && info.Mode().IsRegular() {
				b, _ := os.ReadFile(p)
				buf.Write(b)
			}
			return nil
		})
		out := filepath.Join(dbDir, strings.TrimSuffix(e.Name(), ".d"))
		// Remove first so the write gives a fresh modification time even when the content is
		// the same, as dconf's own rewrite does.
		_ = os.Remove(out)
		if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// aptConfigShell answers "apt-config shell VAR key [VAR key ...]" from the files in
// /etc/apt/apt.conf.d, read in name order with the last value winning, as apt does.
func (r *Runner) aptConfigShell(args []string) ([]byte, error) {
	if len(args) == 0 || args[0] != "shell" || len(args)%2 != 1 {
		return nil, fmt.Errorf("fake apt-config: unexpected %v", args)
	}
	dir := filepath.Join(r.Root, "etc", "apt", "apt.conf.d")
	entries, _ := os.ReadDir(dir)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	values := map[string]string{}
	for _, n := range names {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "//") || !strings.HasSuffix(l, ";") {
				continue
			}
			k, v, ok := strings.Cut(strings.TrimSuffix(l, ";"), " ")
			if !ok {
				continue
			}
			values[strings.ToLower(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	var out strings.Builder
	for i := 1; i+1 < len(args); i += 2 {
		if v, ok := values[strings.ToLower(args[i+1])]; ok {
			fmt.Fprintf(&out, "%s='%s'\n", args[i], v)
		}
	}
	return []byte(out.String()), nil
}

// WriteFile writes a file under the fake root, creating folders (test setup).
func WriteFile(t testing.TB, root, path, content string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// ReadFile reads a file under the fake root; "" when it does not exist.
func ReadFile(t testing.TB, root, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatal(err)
	}
	return string(b)
}

// Snapshot is every file and folder under root with its content, for before/after comparisons.
func Snapshot(t testing.TB, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		switch {
		case info.IsDir():
			out[rel+"/"] = ""
		case info.Mode()&os.ModeSymlink != 0:
			dest, _ := os.Readlink(p)
			out[rel] = "-> " + dest
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out[rel] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
