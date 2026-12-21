//go:build linux

// Package installmanifest records what the Linux agent adds to the PC outside its own state
// directory, so that `amastan-agent uninstall` (the package's prerm) undoes exactly that and
// lists what it left (W7-LINUX L1 item 8, parity row 18).
//
// Format (version 1). One file per owner area, <state>/install-manifest/<owner>.jsonl (0600, in a
// 0700 directory), one JSON object per line:
//
//	{"v":1,"owner":"network","kind":"file","path":"/etc/opt/chrome/policies/managed/amastan.json","sha256":"<hex>"}
//
// Kinds and what uninstall does:
//
//	file             path; sha256 of the bytes written. Removed only while it still holds them.
//	dir              path. Removed only when empty (record it before the files in it).
//	line             path + line: that exact line is removed from a shared text file (mode and
//	                 owner kept). created=true: the file is removed when nothing is left in it.
//	json-member      path + pointer (RFC 6901) + value: the member is removed (or set back to prev
//	                 when the agent replaced a value) while it still equals value. created=true:
//	                 the file is removed when it holds only empty objects.
//	json-array-item  path + pointer to an array + value: that item is removed from the array.
//	nft-table        path "<family> <name>": `nft delete table` when it exists.
//	keep             path + note: never removed, always listed under "Left on this PC".
//
// after: "update-ca-certificates" (runs `update-ca-certificates --fresh`) or "dconf-update" (runs
// `dconf update`), once, when at least one entry carrying it was removed. note: free text for the
// lists. Record replaces an entry about the same thing (same kind, path, line, pointer, and value
// for an array item).
package installmanifest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Kind is what an entry records.
type Kind string

const (
	KindFile          Kind = "file"
	KindDir           Kind = "dir"
	KindLine          Kind = "line"
	KindJSONMember    Kind = "json-member"
	KindJSONArrayItem Kind = "json-array-item"
	KindNftTable      Kind = "nft-table"
	KindKeep          Kind = "keep"
)

// Post actions.
const (
	AfterUpdateCACertificates = "update-ca-certificates"
	AfterDconfUpdate          = "dconf-update"
)

// Entry is one line of a manifest file.
type Entry struct {
	V       int             `json:"v"`
	Owner   string          `json:"owner"`
	Kind    Kind            `json:"kind"`
	Path    string          `json:"path"`
	SHA256  string          `json:"sha256,omitempty"`
	Line    string          `json:"line,omitempty"`
	Pointer string          `json:"pointer,omitempty"`
	Value   json.RawMessage `json:"value,omitempty"`
	Prev    json.RawMessage `json:"prev,omitempty"`
	Created bool            `json:"created,omitempty"`
	After   string          `json:"after,omitempty"`
	Note    string          `json:"note,omitempty"`
}

// Dir is the manifest directory of this agent.
func Dir() string { return filepath.Join(state.Dir(), "install-manifest") }

var (
	ownerRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	nftRe   = regexp.MustCompile(`^(inet|ip|ip6|arp|bridge|netdev) [a-z_][a-z0-9_]{0,63}$`)
	hexRe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	mu      sync.Mutex // one writer per process (the service's areas record concurrently)
)

func validate(e Entry) error {
	if !ownerRe.MatchString(e.Owner) {
		return fmt.Errorf("owner %q: lower-case letters, digits and '-'", e.Owner)
	}
	if e.After != "" && e.After != AfterUpdateCACertificates && e.After != AfterDconfUpdate {
		return fmt.Errorf("after %q is not a known action", e.After)
	}
	if e.Kind == KindNftTable {
		if !nftRe.MatchString(e.Path) {
			return fmt.Errorf("nft table %q: want \"<family> <name>\"", e.Path)
		}
		return nil
	}
	if !filepath.IsAbs(e.Path) || filepath.Clean(e.Path) != e.Path || e.Path == "/" {
		return fmt.Errorf("path %q: want a clean absolute path", e.Path)
	}
	switch e.Kind {
	case KindFile:
		if !hexRe.MatchString(e.SHA256) {
			return errors.New("file: sha256 of the written bytes is required")
		}
	case KindDir, KindKeep:
	case KindLine:
		if e.Line == "" || strings.ContainsAny(e.Line, "\r\n") {
			return errors.New("line: one non-empty line is required")
		}
	case KindJSONMember, KindJSONArrayItem:
		if !strings.HasPrefix(e.Pointer, "/") {
			return fmt.Errorf("pointer %q: want an RFC 6901 pointer", e.Pointer)
		}
		if len(e.Value) == 0 || !json.Valid(e.Value) {
			return errors.New("value: the JSON the agent set is required")
		}
		if len(e.Prev) > 0 && !json.Valid(e.Prev) {
			return errors.New("prev: not JSON")
		}
	default:
		return fmt.Errorf("kind %q is not known", e.Kind)
	}
	return nil
}

func sameThing(a, b Entry) bool {
	if a.Kind != b.Kind || a.Path != b.Path || a.Line != b.Line || a.Pointer != b.Pointer {
		return false
	}
	if a.Kind == KindJSONArrayItem {
		return jsonEqual(a.Value, b.Value)
	}
	return true
}

// Record adds e to its owner's manifest (or replaces the entry about the same thing).
func Record(dir string, e Entry) error {
	if err := validate(e); err != nil {
		return fmt.Errorf("install manifest: %w", err)
	}
	e.V = 1
	mu.Lock()
	defer mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, e.Owner+".jsonl")
	entries, _, err := loadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	out := entries[:0]
	for _, old := range entries {
		if !sameThing(old, e) {
			out = append(out, old)
		}
	}
	return writeFile(path, append(out, e))
}

func loadFile(path string) ([]Entry, []string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var entries []Entry
	var bad []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			bad = append(bad, fmt.Sprintf("%s line %d: not readable", path, n))
			continue
		}
		entries = append(entries, e)
	}
	return entries, bad, sc.Err()
}

func writeFile(path string, entries []Entry) error {
	if len(entries) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	var buf bytes.Buffer
	for _, e := range entries {
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	return state.WriteAtomic(path, buf.Bytes(), 0o600)
}

func ownerFiles(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	sort.Strings(files)
	return files
}

// Load returns every entry of every owner (an unreadable line is an error).
func Load(dir string) ([]Entry, error) {
	var all []Entry
	for _, f := range ownerFiles(dir) {
		entries, bad, err := loadFile(f)
		if err != nil {
			return nil, err
		}
		if len(bad) > 0 {
			return nil, errors.New(strings.Join(bad, "; "))
		}
		all = append(all, entries...)
	}
	return all, nil
}

// System runs the few commands uninstall needs (nft, update-ca-certificates, dconf).
type System interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// OS runs them for real, with a fixed PATH and a timeout.
type OS struct{}

func (OS) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}

// Report is what uninstall prints, as the Windows uninstaller does.
type Report struct {
	Removed []string
	Left    []string
	Failed  []string
}

// Print writes "Removed:", "Left on this PC:" and, when something failed, "Could not remove:".
func (r Report) Print(w io.Writer) {
	list := func(title string, items []string) {
		fmt.Fprintf(w, "%s:\n", title)
		if len(items) == 0 {
			fmt.Fprintln(w, "  (nothing)")
		}
		for _, it := range items {
			fmt.Fprintf(w, "  %s\n", it)
		}
	}
	list("Removed", r.Removed)
	list("Left on this PC", r.Left)
	if len(r.Failed) > 0 {
		list("Could not remove", r.Failed)
	}
}

type outcome int

const (
	done outcome = iota // removed, or already gone
	left
	failed
)

// Undo undoes every entry it safely can, runs the post actions once, rewrites the manifest with
// what is still there (left or failed) and reports.
func Undo(ctx context.Context, dir string, sys System) Report {
	mu.Lock()
	defer mu.Unlock()
	var rep Report
	type item struct {
		file string
		e    Entry
		out  outcome
	}
	var items []*item
	for _, f := range ownerFiles(dir) {
		entries, bad, err := loadFile(f)
		if err != nil {
			rep.Failed = append(rep.Failed, fmt.Sprintf("%s: %v", f, err))
			continue
		}
		rep.Failed = append(rep.Failed, bad...)
		for _, e := range entries {
			items = append(items, &item{file: f, e: e})
		}
	}
	// Files, lines, members and tables first (newest first), then directories, deepest first.
	var order []*item
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].e.Kind != KindDir {
			order = append(order, items[i])
		}
	}
	var dirs []*item
	for _, it := range items {
		if it.e.Kind == KindDir {
			dirs = append(dirs, it)
		}
	}
	sort.SliceStable(dirs, func(i, j int) bool { return len(dirs[i].e.Path) > len(dirs[j].e.Path) })
	order = append(order, dirs...)

	after := map[string]bool{}
	for _, it := range order {
		var msg string
		it.out, msg = undoOne(ctx, it.e, sys)
		switch it.out {
		case done:
			if msg != "" {
				rep.Removed = append(rep.Removed, msg)
				if it.e.After != "" {
					after[it.e.After] = true
				}
			}
		case left:
			rep.Left = append(rep.Left, msg)
		case failed:
			rep.Failed = append(rep.Failed, msg)
		}
	}
	for _, a := range []string{AfterUpdateCACertificates, AfterDconfUpdate} {
		if !after[a] {
			continue
		}
		name, args := "update-ca-certificates", []string{"--fresh"}
		if a == AfterDconfUpdate {
			name, args = "dconf", []string{"update"}
		}
		if out, err := sys.Run(ctx, name, args...); err != nil {
			rep.Failed = append(rep.Failed, fmt.Sprintf("%s %s: %v %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out))))
		}
	}
	// Keep in the manifest what is still on the PC.
	keep := map[string][]Entry{}
	for _, it := range items {
		if _, ok := keep[it.file]; !ok {
			keep[it.file] = nil
		}
		if it.out != done {
			keep[it.file] = append(keep[it.file], it.e)
		}
	}
	for f, entries := range keep {
		if err := writeFile(f, entries); err != nil {
			rep.Failed = append(rep.Failed, fmt.Sprintf("%s: %v", f, err))
		}
	}
	return rep
}

func withNote(s string, e Entry) string {
	if e.Note != "" {
		return s + " (" + e.Note + ")"
	}
	return s
}

// undoOne returns the outcome and the line for the report ("" for something already gone).
func undoOne(ctx context.Context, e Entry, sys System) (outcome, string) {
	if err := validate(e); err != nil {
		return left, fmt.Sprintf("%s (manifest entry not used: %v)", e.Path, err)
	}
	switch e.Kind {
	case KindKeep:
		return left, withNote(e.Path, e)
	case KindNftTable:
		fam, name, _ := strings.Cut(e.Path, " ")
		out, err := sys.Run(ctx, "nft", "list", "table", fam, name)
		if err != nil {
			if strings.Contains(string(out)+err.Error(), "No such file or directory") {
				return done, ""
			}
			return failed, fmt.Sprintf("nftables table %s: %v %s", e.Path, err, strings.TrimSpace(string(out)))
		}
		if out, err := sys.Run(ctx, "nft", "delete", "table", fam, name); err != nil {
			return failed, fmt.Sprintf("nftables table %s: %v %s", e.Path, err, strings.TrimSpace(string(out)))
		}
		return done, "nftables table " + e.Path
	}
	fi, err := os.Lstat(e.Path)
	if errors.Is(err, os.ErrNotExist) {
		return done, ""
	}
	if err != nil {
		return failed, fmt.Sprintf("%s: %v", e.Path, err)
	}
	if e.Kind == KindDir {
		if !fi.IsDir() {
			return left, e.Path + " (not a directory)"
		}
		if err := syscall.Rmdir(e.Path); err != nil {
			if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
				return left, e.Path + " (not empty: holds files the agent did not add)"
			}
			return failed, fmt.Sprintf("%s: %v", e.Path, err)
		}
		return done, e.Path
	}
	if !fi.Mode().IsRegular() {
		return left, e.Path + " (not a plain file)"
	}
	raw, err := os.ReadFile(e.Path)
	if err != nil {
		return failed, fmt.Sprintf("%s: %v", e.Path, err)
	}
	switch e.Kind {
	case KindFile:
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			return left, e.Path + " (changed since the agent wrote it)"
		}
		if err := os.Remove(e.Path); err != nil {
			return failed, fmt.Sprintf("%s: %v", e.Path, err)
		}
		return done, e.Path
	case KindLine:
		return undoLine(e, fi, raw)
	case KindJSONMember, KindJSONArrayItem:
		return undoJSON(e, fi, raw)
	}
	return left, e.Path
}

func undoLine(e Entry, fi os.FileInfo, raw []byte) (outcome, string) {
	lines := strings.SplitAfter(string(raw), "\n")
	var kept strings.Builder
	found := false
	for _, l := range lines {
		if strings.TrimRight(l, "\r\n") == e.Line {
			found = true
			continue
		}
		kept.WriteString(l)
	}
	if !found {
		return done, ""
	}
	label := fmt.Sprintf("%s (line %s)", e.Path, e.Line)
	if e.Created && strings.TrimSpace(kept.String()) == "" {
		if err := os.Remove(e.Path); err != nil {
			return failed, fmt.Sprintf("%s: %v", label, err)
		}
		return done, label
	}
	if err := replaceKeeping(e.Path, fi, []byte(kept.String())); err != nil {
		return failed, fmt.Sprintf("%s: %v", label, err)
	}
	return done, label
}

func undoJSON(e Entry, fi os.FileInfo, raw []byte) (outcome, string) {
	label := e.Path + " " + e.Pointer
	var doc any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return left, label + " (the file is no longer JSON)"
	}
	keys, err := splitPointer(e.Pointer)
	if err != nil {
		return left, label + " (" + err.Error() + ")"
	}
	parent, ok := walk(doc, keys[:len(keys)-1])
	if !ok {
		return done, ""
	}
	last := keys[len(keys)-1]
	cur, present := parent[last]
	if !present {
		return done, ""
	}
	if e.Kind == KindJSONMember {
		if !jsonEqualAny(cur, e.Value) {
			return left, label + " (changed since the agent set it)"
		}
		if len(e.Prev) > 0 {
			var prev any
			pd := json.NewDecoder(bytes.NewReader(e.Prev))
			pd.UseNumber()
			if err := pd.Decode(&prev); err != nil {
				return left, label + " (prev not JSON)"
			}
			parent[last] = prev
		} else {
			delete(parent, last)
		}
	} else {
		arr, ok := cur.([]any)
		if !ok {
			return left, label + " (no longer a list)"
		}
		out := arr[:0:0]
		found := false
		for _, it := range arr {
			if jsonEqualAny(it, e.Value) {
				found = true
				continue
			}
			out = append(out, it)
		}
		if !found {
			return done, ""
		}
		parent[last] = out
		label = fmt.Sprintf("%s %s item %s", e.Path, e.Pointer, string(e.Value))
	}
	if e.Created && emptyJSON(doc) {
		if err := os.Remove(e.Path); err != nil {
			return failed, fmt.Sprintf("%s: %v", label, err)
		}
		return done, label
	}
	outRaw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return failed, fmt.Sprintf("%s: %v", label, err)
	}
	if err := replaceKeeping(e.Path, fi, append(outRaw, '\n')); err != nil {
		return failed, fmt.Sprintf("%s: %v", label, err)
	}
	return done, label
}

func splitPointer(p string) ([]string, error) {
	parts := strings.Split(p[1:], "/")
	for i, s := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
	}
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return nil, errors.New("empty member name")
	}
	return parts, nil
}

func walk(doc any, keys []string) (map[string]any, bool) {
	cur, ok := doc.(map[string]any)
	if !ok {
		return nil, false
	}
	for _, k := range keys {
		next, ok := cur[k].(map[string]any)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func emptyJSON(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for _, c := range x {
			if !emptyJSON(c) {
				return false
			}
		}
		return true
	case []any:
		return len(x) == 0
	}
	return false
}

func decodeAny(raw []byte) (any, error) {
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	err := d.Decode(&v)
	return v, err
}

func jsonEqualAny(cur any, want json.RawMessage) bool {
	w, err := decodeAny(want)
	if err != nil {
		return false
	}
	// Round-trip cur so both sides have the same number and nesting shapes.
	raw, err := json.Marshal(cur)
	if err != nil {
		return false
	}
	c, err := decodeAny(raw)
	return err == nil && reflect.DeepEqual(c, w)
}

func jsonEqual(a, b json.RawMessage) bool {
	x, err := decodeAny(a)
	return err == nil && jsonEqualAny(x, b)
}

// replaceKeeping writes data over path through a temp file in the same directory, with the old
// file's mode and owner, then renames it into place.
func replaceKeeping(path string, fi os.FileInfo, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".amastan-undo-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if err := os.Lchown(name, int(st.Uid), int(st.Gid)); err != nil && os.Geteuid() == 0 {
			return err
		}
	}
	if err := os.Chmod(name, fi.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(name, path)
}
