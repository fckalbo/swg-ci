//go:build linux

package installmanifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L1 item 8 (parity row 18, core part): the Windows uninstaller undoes only what the
// agent added and prints "Removed" / "Left on this PC" (W6-F). On Linux the agent records what it
// adds to the PC in an install manifest (one JSON object per line, one file per owner area: core,
// network, trust, ...) and `amastan-agent uninstall` (run by the package's prerm) undoes exactly
// that: a file only while it still holds what the agent wrote, one line or one JSON member of a
// shared file, an nftables table, a directory only when empty. Everything else stays and is listed.

type recSys struct {
	calls []string
	fail  map[string]error // command line -> error
}

func (s *recSys) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	s.calls = append(s.calls, line)
	if err, ok := s.fail[line]; ok {
		return []byte("Error: " + err.Error()), err
	}
	return nil, nil
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustRecord(t *testing.T, dir string, e Entry) {
	t.Helper()
	if err := Record(dir, e); err != nil {
		t.Fatalf("Record %+v: %v", e, err)
	}
}

func TestRecordWritesOneOwnerOnlyFilePerOwnerOneEntryPerLine(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "install-manifest")
	root := t.TempDir()
	ca := filepath.Join(root, "amastan-appliance-ca.crt")
	write(t, ca, "pem")
	mustRecord(t, dir, Entry{Owner: "trust", Kind: KindFile, Path: ca, SHA256: sum([]byte("pem")), After: AfterUpdateCACertificates})
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindLine, Path: filepath.Join(root, "environment"), Line: "http_proxy=http://192.0.2.79:80/"})
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("manifest dir %v %v, want 0700", fi, err)
	}
	for _, owner := range []string{"trust", "network"} {
		p := filepath.Join(dir, owner+".jsonl")
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v, want 0600", p, fi, err)
		}
		raw, _ := os.ReadFile(p)
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) != 1 {
			t.Fatalf("%s: want one entry per line, got %q", p, raw)
		}
		var e Entry
		if err := json.Unmarshal([]byte(lines[0]), &e); err != nil || e.V != 1 || e.Owner != owner {
			t.Fatalf("%s: line %q (%v)", p, lines[0], err)
		}
	}
	got, err := Load(dir)
	if err != nil || len(got) != 2 {
		t.Fatalf("Load: %v %v", got, err)
	}
}

func TestRecordReplacesTheSameThing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	path := filepath.Join(t.TempDir(), "amastan.json")
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindFile, Path: path, SHA256: sum([]byte("a"))})
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindFile, Path: path, SHA256: sum([]byte("b"))}) // drift repair rewrote it
	got, _ := Load(dir)
	if len(got) != 1 || got[0].SHA256 != sum([]byte("b")) {
		t.Fatalf("a rewritten file must replace its entry, got %+v", got)
	}
}

func TestRecordRefusesWhatCouldNotBeUndoneSafely(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	for name, e := range map[string]Entry{
		"relative path":       {Owner: "network", Kind: KindFile, Path: "etc/x", SHA256: sum(nil)},
		"dot-dot":             {Owner: "network", Kind: KindFile, Path: "/etc/../etc/x", SHA256: sum(nil)},
		"root":                {Owner: "network", Kind: KindDir, Path: "/"},
		"file without sha256": {Owner: "network", Kind: KindFile, Path: "/etc/x"},
		"line without line":   {Owner: "network", Kind: KindLine, Path: "/etc/environment"},
		"line with newline":   {Owner: "network", Kind: KindLine, Path: "/etc/environment", Line: "a\nb"},
		"json bad pointer":    {Owner: "network", Kind: KindJSONMember, Path: "/etc/x.json", Pointer: "policies", Value: json.RawMessage(`1`)},
		"json no value":       {Owner: "network", Kind: KindJSONMember, Path: "/etc/x.json", Pointer: "/policies/Proxy"},
		"nft bad name":        {Owner: "network", Kind: KindNftTable, Path: "inet amastan;flush"},
		"nft bad family":      {Owner: "network", Kind: KindNftTable, Path: "evil amastan_agent"},
		"unknown kind":        {Owner: "network", Kind: "shell", Path: "/etc/x"},
		"bad owner":           {Owner: "../core", Kind: KindKeep, Path: "/etc/x"},
		"unknown after":       {Owner: "trust", Kind: KindFile, Path: "/etc/x", SHA256: sum(nil), After: "rm -rf /"},
	} {
		if err := Record(dir, e); err == nil {
			t.Errorf("%s: Record must refuse %+v", name, e)
		}
	}
}

// The whole removal: what is still the agent's goes, the rest is listed, the foreign settings in
// shared files stay, the post actions run once, and the manifest keeps only what was not undone.
func TestUndoRemovesExactlyWhatTheAgentAdded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "install-manifest")
	root := t.TempDir()
	sys := &recSys{}

	// trust: a CA file still as written, and one someone changed since.
	caOurs := filepath.Join(root, "usr/local/share/ca-certificates/amastan-appliance-ca.crt")
	write(t, caOurs, "ours")
	mustRecord(t, dir, Entry{Owner: "trust", Kind: KindFile, Path: caOurs, SHA256: sum([]byte("ours")), After: AfterUpdateCACertificates, Note: "appliance CA"})
	caChanged := filepath.Join(root, "usr/local/share/ca-certificates/amastan-interception-ca.crt")
	write(t, caChanged, "someone else's content")
	mustRecord(t, dir, Entry{Owner: "trust", Kind: KindFile, Path: caChanged, SHA256: sum([]byte("what we wrote"))})

	// network: a line in /etc/environment among foreign lines.
	env := filepath.Join(root, "etc/environment")
	write(t, env, "PATH=\"/usr/local/bin:/usr/bin\"\nhttp_proxy=http://192.0.2.79:80/\nLANG=C.UTF-8\n")
	if err := os.Chmod(env, 0o640); err != nil {
		t.Fatal(err)
	}
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindLine, Path: env, Line: "http_proxy=http://192.0.2.79:80/"})

	// network: Firefox policies.json shared with a foreign policy; our Proxy member, and our
	// DNSOverHTTPS that replaced a foreign value (restored).
	pol := filepath.Join(root, "etc/firefox/policies/policies.json")
	write(t, pol, `{"policies":{"DisableTelemetry":true,"DNSOverHTTPS":{"Enabled":false,"Locked":true},"Proxy":{"Mode":"manual","Locked":true},"Certificates":{"Install":["/opt/corp/root.crt","/usr/local/share/ca-certificates/amastan-appliance-ca.crt"]}}}`)
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindJSONMember, Path: pol, Pointer: "/policies/Proxy", Value: json.RawMessage(`{"Mode":"manual","Locked":true}`)})
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindJSONMember, Path: pol, Pointer: "/policies/DNSOverHTTPS", Value: json.RawMessage(`{"Enabled":false,"Locked":true}`), Prev: json.RawMessage(`{"Enabled":true}`)})
	mustRecord(t, dir, Entry{Owner: "trust", Kind: KindJSONArrayItem, Path: pol, Pointer: "/policies/Certificates/Install", Value: json.RawMessage(`"/usr/local/share/ca-certificates/amastan-appliance-ca.crt"`)})

	// network: a Chrome policy file in a directory the agent created, and a dconf keyfile.
	chromeDir := filepath.Join(root, "etc/opt/chrome/policies/managed")
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindDir, Path: chromeDir})
	chrome := filepath.Join(chromeDir, "amastan.json")
	write(t, chrome, `{"ProxyMode":"fixed_servers"}`)
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindFile, Path: chrome, SHA256: sum([]byte(`{"ProxyMode":"fixed_servers"}`))})
	dconf := filepath.Join(root, "etc/dconf/db/local.d/00-amastan-proxy")
	write(t, dconf, "[system/proxy]\nmode='manual'\n")
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindFile, Path: dconf, SHA256: sum([]byte("[system/proxy]\nmode='manual'\n")), After: AfterDconfUpdate})
	// a directory that now also holds a foreign file
	sharedDir := filepath.Join(root, "etc/chromium/policies/managed")
	write(t, filepath.Join(sharedDir, "corp.json"), "{}")
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindDir, Path: sharedDir})

	// network: the nftables table; trust: a thing the agent never removes.
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindNftTable, Path: "inet amastan_agent"})
	mustRecord(t, dir, Entry{Owner: "core", Kind: KindKeep, Path: "/var/lib/systemd/credential.secret", Note: "systemd's host credential key"})

	rep := Undo(context.Background(), dir, sys)

	if _, err := os.Lstat(caOurs); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("our CA file is still there")
	}
	if raw, _ := os.ReadFile(caChanged); string(raw) != "someone else's content" {
		t.Errorf("a changed file was touched")
	}
	if raw, _ := os.ReadFile(env); string(raw) != "PATH=\"/usr/local/bin:/usr/bin\"\nLANG=C.UTF-8\n" {
		t.Errorf("/etc/environment = %q: only our line goes", raw)
	}
	if fi, _ := os.Stat(env); fi.Mode().Perm() != 0o640 {
		t.Errorf("/etc/environment mode %v: the mode must be kept", fi.Mode().Perm())
	}
	var doc map[string]map[string]any
	raw, _ := os.ReadFile(pol)
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("policies.json no longer JSON: %q", raw)
	}
	p := doc["policies"]
	if _, ok := p["Proxy"]; ok {
		t.Errorf("our Proxy policy is still there: %s", raw)
	}
	if p["DisableTelemetry"] != true {
		t.Errorf("a foreign policy was removed: %s", raw)
	}
	if doh, _ := json.Marshal(p["DNSOverHTTPS"]); string(doh) != `{"Enabled":true}` {
		t.Errorf("DNSOverHTTPS = %s, want the value from before the agent", doh)
	}
	if inst, _ := json.Marshal(p["Certificates"]); string(inst) != `{"Install":["/opt/corp/root.crt"]}` {
		t.Errorf("Certificates = %s, want only the foreign CA", inst)
	}
	for _, gone := range []string{chrome, chromeDir, dconf} {
		if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(sharedDir, "corp.json")); err != nil {
		t.Errorf("a foreign file in a directory the agent created was removed")
	}

	wantCalls := []string{"nft list table inet amastan_agent", "nft delete table inet amastan_agent", "update-ca-certificates --fresh", "dconf update"}
	for _, w := range wantCalls {
		n := 0
		for _, c := range sys.calls {
			if c == w {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%q ran %d times, want once (calls %v)", w, n, sys.calls)
		}
	}

	all := strings.Join(rep.Removed, "\n")
	for _, w := range []string{caOurs, env, pol, chrome, chromeDir, dconf, "nftables table inet amastan_agent"} {
		if !strings.Contains(all, w) {
			t.Errorf("Removed does not name %s:\n%s", w, all)
		}
	}
	left := strings.Join(rep.Left, "\n")
	for _, w := range []string{caChanged, sharedDir, "/var/lib/systemd/credential.secret"} {
		if !strings.Contains(left, w) {
			t.Errorf("Left does not name %s:\n%s", w, left)
		}
	}
	if len(rep.Failed) != 0 {
		t.Errorf("Failed: %v", rep.Failed)
	}

	var out bytes.Buffer
	rep.Print(&out)
	if !strings.Contains(out.String(), "Removed:\n") || !strings.Contains(out.String(), "Left on this PC:\n") || strings.Contains(out.String(), "Could not remove") {
		t.Errorf("report:\n%s", out.String())
	}

	// What was undone is gone from the manifest; what was left stays listed (and a second run
	// changes nothing).
	rest, _ := Load(dir)
	if len(rest) != 3 {
		t.Errorf("manifest after undo: %+v, want the 3 left entries", rest)
	}
	sys2 := &recSys{}
	rep2 := Undo(context.Background(), dir, sys2)
	if len(rep2.Removed) != 0 || len(rep2.Left) != 3 || len(sys2.calls) != 0 {
		t.Errorf("second run: removed %v left %v calls %v", rep2.Removed, rep2.Left, sys2.calls)
	}
}

func TestUndoRemovesAJSONFileTheAgentCreatedOnceItIsEmpty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	pol := filepath.Join(t.TempDir(), "policies.json")
	write(t, pol, `{"policies":{"Proxy":{"Mode":"manual"}}}`)
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindJSONMember, Path: pol, Pointer: "/policies/Proxy", Value: json.RawMessage(`{"Mode":"manual"}`), Created: true})
	Undo(context.Background(), dir, &recSys{})
	if _, err := os.Lstat(pol); !errors.Is(err, os.ErrNotExist) {
		raw, _ := os.ReadFile(pol)
		t.Fatalf("a policies.json the agent created and that holds nothing else must go: %q", raw)
	}
}

func TestUndoLeavesAJSONMemberSomeoneChanged(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	pol := filepath.Join(t.TempDir(), "policies.json")
	write(t, pol, `{"policies":{"Proxy":{"Mode":"none"}}}`)
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindJSONMember, Path: pol, Pointer: "/policies/Proxy", Value: json.RawMessage(`{"Mode":"manual"}`)})
	rep := Undo(context.Background(), dir, &recSys{})
	if raw, _ := os.ReadFile(pol); !strings.Contains(string(raw), `"none"`) {
		t.Fatalf("a member someone changed was removed: %q", raw)
	}
	if len(rep.Left) != 1 || !strings.Contains(rep.Left[0], "/policies/Proxy") {
		t.Fatalf("Left=%v", rep.Left)
	}
}

func TestUndoNeverFollowsASymlink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	root := t.TempDir()
	target := filepath.Join(root, "precious")
	write(t, target, "same bytes")
	link := filepath.Join(root, "amastan.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindFile, Path: link, SHA256: sum([]byte("same bytes"))})
	rep := Undo(context.Background(), dir, &recSys{})
	if _, err := os.Stat(target); err != nil {
		t.Fatal("the symlink target was removed")
	}
	if len(rep.Left) != 1 || !strings.Contains(rep.Left[0], "not a plain file") {
		t.Fatalf("Left=%v", rep.Left)
	}
}

func TestUndoReportsWhatFailedAndKeepsItForTheNextRun(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindNftTable, Path: "inet amastan_agent"})
	sys := &recSys{fail: map[string]error{"nft delete table inet amastan_agent": errors.New("Operation not permitted")}}
	rep := Undo(context.Background(), dir, sys)
	if len(rep.Failed) != 1 || !strings.Contains(rep.Failed[0], "Operation not permitted") {
		t.Fatalf("Failed=%v", rep.Failed)
	}
	var out bytes.Buffer
	rep.Print(&out)
	if !strings.Contains(out.String(), "Could not remove:\n") {
		t.Fatalf("report:\n%s", out.String())
	}
	if rest, _ := Load(dir); len(rest) != 1 {
		t.Fatalf("a failed entry must stay in the manifest: %+v", rest)
	}
}

func TestUndoSkipsAnNftTableThatIsAlreadyGone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	mustRecord(t, dir, Entry{Owner: "network", Kind: KindNftTable, Path: "inet amastan_agent"})
	sys := &recSys{fail: map[string]error{"nft list table inet amastan_agent": errors.New("No such file or directory")}}
	rep := Undo(context.Background(), dir, sys)
	for _, c := range sys.calls {
		if strings.HasPrefix(c, "nft delete") {
			t.Fatalf("deleted a table that is not there: %v", sys.calls)
		}
	}
	if len(rep.Failed) != 0 || len(rep.Left) != 0 {
		t.Fatalf("an absent table is neither left nor failed: %+v", rep)
	}
}

func TestUndoRunsNoPostActionWhenNothingOfThatKindWasRemoved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "m")
	ca := filepath.Join(t.TempDir(), "amastan-appliance-ca.crt")
	write(t, ca, "changed")
	mustRecord(t, dir, Entry{Owner: "trust", Kind: KindFile, Path: ca, SHA256: sum([]byte("written")), After: AfterUpdateCACertificates})
	sys := &recSys{}
	Undo(context.Background(), dir, sys)
	if len(sys.calls) != 0 {
		t.Fatalf("update-ca-certificates must not run when no CA was removed: %v", sys.calls)
	}
}

func TestEmptyManifestPrintsNothingRemoved(t *testing.T) {
	rep := Undo(context.Background(), filepath.Join(t.TempDir(), "none"), &recSys{})
	var out bytes.Buffer
	rep.Print(&out)
	if out.String() != "Removed:\n  (nothing)\nLeft on this PC:\n  (nothing)\n" {
		t.Fatalf("report:\n%q", out.String())
	}
}
