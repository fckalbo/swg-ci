//go:build linux

package linuxpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ManifestFile is the ledger in the agent state folder. It lists what the network area added to the
// PC and what it last set; it holds no secret (the files it copies from are world-readable).
const ManifestFile = "linux-policy-manifest.json"

// Entry kinds.
const (
	KindFile      = "file"      // a whole file the agent created (removed)
	KindGenerated = "generated" // a file a tool made from the agent's files (the compiled dconf db)
	KindDir       = "dir"       // a folder the agent created (removed when empty)
	KindBlock     = "block"     // the agent's marked block in a shared file (/etc/environment)
	KindLine      = "line"      // one line the agent inserted in a shared file (dconf profile)
	KindJSONKeys  = "json_keys" // top-level policies the agent owns in a JSON policy file
	KindNftTable  = "nft_table" // the agent's nftables table
)

// Entry is one thing the agent added.
type Entry struct {
	Area string `json:"area"` // network | browser | firewall
	Kind string `json:"kind"`
	Path string `json:"path"` // PC path, or "inet amastan_agent" for the table
	// Created: the agent created the file (removed when nothing foreign is left in it).
	Created bool `json:"created,omitempty"`
	// Inserted is the exact text a block or line entry added, so removal gives back the bytes.
	Inserted string `json:"inserted,omitempty"`
	// Keys are the policies a json_keys entry owns.
	Keys []string `json:"keys,omitempty"`
	// Prior holds foreign values a json_keys entry replaced, put back on removal.
	Prior map[string]json.RawMessage `json:"prior,omitempty"`
	// Original is a foreign JSON file as it was before the agent first changed it, given back
	// byte for byte when removal leaves the same policies.
	Original string `json:"original,omitempty"`
}

// Manifest is the ledger.
type Manifest struct {
	Version int                        `json:"version"`
	Entries []Entry                    `json:"entries"`
	Applied map[string]json.RawMessage `json:"applied,omitempty"`
}

func (h *Host) manifestPath() string { return filepath.Join(h.stateDir(), ManifestFile) }

// load reads the ledger. A missing one is empty; an unreadable one is an error, so nothing the
// agent added is ever forgotten by overwriting it.
func (h *Host) load() (*Manifest, error) {
	raw, err := os.ReadFile(h.manifestPath())
	if errors.Is(err, fs.ErrNotExist) {
		return &Manifest{Version: 1}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the policy ledger: %w", err)
	}
	m := &Manifest{}
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("the policy ledger %s is not readable: %w", h.manifestPath(), err)
	}
	return m, nil
}

// save writes the ledger 0600 in a 0700 folder, atomically.
func (h *Host) save(m *Manifest) error {
	m.Version = 1
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	dir := h.stateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("write the policy ledger: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".manifest-*")
	if err != nil {
		return fmt.Errorf("write the policy ledger: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return fmt.Errorf("write the policy ledger: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write the policy ledger: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return fmt.Errorf("write the policy ledger: %w", err)
	}
	if err := os.Rename(tmp.Name(), h.manifestPath()); err != nil {
		return fmt.Errorf("write the policy ledger: %w", err)
	}
	return nil
}

func (m *Manifest) find(area, kind, path string) *Entry {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Area == area && e.Kind == kind && e.Path == path {
			return e
		}
	}
	return nil
}

// record adds e, or updates the entry for the same area, kind and path. Created, Inserted, Prior
// and Original keep what was first recorded: they describe the PC before the agent.
func (m *Manifest) record(e Entry) {
	old := m.find(e.Area, e.Kind, e.Path)
	if old == nil {
		m.Entries = append(m.Entries, e)
		return
	}
	old.Created = old.Created || e.Created
	if old.Inserted == "" {
		old.Inserted = e.Inserted
	}
	if old.Original == "" {
		old.Original = e.Original
	}
	for k, v := range e.Prior {
		if old.Prior == nil {
			old.Prior = map[string]json.RawMessage{}
		}
		if _, ok := old.Prior[k]; !ok {
			old.Prior[k] = v
		}
	}
	old.Keys = e.Keys
}

// drop removes the entry for area, kind and path.
func (m *Manifest) drop(area, kind, path string) {
	var out []Entry
	for _, e := range m.Entries {
		if !(e.Area == area && e.Kind == kind && e.Path == path) {
			out = append(out, e)
		}
	}
	m.Entries = out
}

// owner returns the area that owns key in the JSON policy file at path, or "".
func (m *Manifest) owner(path, key string) string {
	for _, e := range m.Entries {
		if e.Kind == KindJSONKeys && e.Path == path {
			for _, k := range e.Keys {
				if k == key {
					return e.Area
				}
			}
		}
	}
	return ""
}

// agentCreated reports whether any entry says the agent created the file at path.
func (m *Manifest) agentCreated(path string) bool {
	for _, e := range m.Entries {
		if e.Path == path && e.Created {
			return true
		}
	}
	return false
}

// keysEntries counts the json_keys entries for path (one per area).
func (m *Manifest) keysEntries(path string) int {
	n := 0
	for _, e := range m.Entries {
		if e.Kind == KindJSONKeys && e.Path == path {
			n++
		}
	}
	return n
}

func (m *Manifest) applied(area string, v any) bool {
	raw, ok := m.Applied[area]
	if !ok {
		return false
	}
	return json.Unmarshal(raw, v) == nil
}

func (m *Manifest) setApplied(area string, v any) {
	if m.Applied == nil {
		m.Applied = map[string]json.RawMessage{}
	}
	if v == nil {
		delete(m.Applied, area)
		return
	}
	raw, _ := json.Marshal(v)
	m.Applied[area] = raw
}

// Entries lists what the network area added to this PC, for L1's install manifest and support.
func (h *Host) Entries() ([]Entry, error) {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		return nil, err
	}
	return append([]Entry(nil), m.Entries...), nil
}

// Removal is what Uninstall took away and what it left, like the Windows uninstaller's lists.
type Removal struct {
	Removed []string
	Left    []string
}

// Uninstall removes everything the ledger says the network area added (W7-LINUX L2 item 6): the
// nftables table, the proxy block, line, files and policies, DoH off, the folders it created; it
// puts back foreign values it replaced and lists the foreign settings it kept. The DNS intent and
// the applied records are cleared. Running it again finds nothing and does not fail. If a step
// fails the ledger is kept, so a later run can finish.
func (h *Host) Uninstall(ctx context.Context) (Removal, error) {
	mu.Lock()
	defer mu.Unlock()
	var rem Removal
	if err := h.needRoot(); err != nil {
		return rem, err
	}
	m, err := h.load()
	if err != nil {
		return rem, err
	}
	entries := append([]Entry(nil), m.Entries...)
	var errs []error
	dconfTouched, envTouched := false, false
	// Everything but folders and generated files, newest first.
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.Kind == KindDir || e.Kind == KindGenerated {
			continue
		}
		if err := h.undo(ctx, m, e, &rem); err != nil {
			errs = append(errs, err)
			continue
		}
		dconfTouched = dconfTouched || strings.HasPrefix(e.Path, "/etc/dconf/")
		envTouched = envTouched || e.Path == envPath
	}
	// The agent's dconf keyfiles are gone: recompile first, so open sessions drop the values and
	// locks now, then remove the compiled database.
	if dconfTouched && h.Run.Has("dconf") {
		if _, err := h.Run.Run(ctx, nil, "dconf", "update"); err != nil {
			errs = append(errs, err)
		}
	}
	for i := len(entries) - 1; i >= 0; i-- {
		if e := entries[i]; e.Kind == KindGenerated {
			if ok, err := h.removeFile(e.Path); err != nil {
				errs = append(errs, err)
			} else if ok {
				rem.Removed = append(rem.Removed, "file "+e.Path)
			}
		}
	}
	// Folders deepest first; one with something foreign in it stays.
	var dirs []string
	for _, e := range entries {
		if e.Kind == KindDir {
			dirs = append(dirs, e.Path)
		}
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		err := os.Remove(h.p(d))
		switch {
		case err == nil:
			rem.Removed = append(rem.Removed, "folder "+d)
		case errors.Is(err, fs.ErrNotExist):
		default:
			rem.Left = append(rem.Left, "folder "+d+": not empty, kept")
		}
	}
	if envTouched {
		h.restartSnapd(ctx)
	}
	rem.Removed, rem.Left = unique(rem.Removed), unique(rem.Left)
	if len(errs) > 0 {
		return rem, errors.Join(errs...)
	}
	m.Entries, m.Applied = nil, nil
	if err := h.save(m); err != nil {
		return rem, err
	}
	return rem, nil
}

// undo removes one entry and notes it.
func (h *Host) undo(ctx context.Context, m *Manifest, e Entry, rem *Removal) error {
	switch e.Kind {
	case KindFile:
		ok, err := h.removeFile(e.Path)
		if ok {
			rem.Removed = append(rem.Removed, "file "+e.Path)
		}
		return err
	case KindNftTable:
		if !h.Run.Has("nft") {
			return fmt.Errorf("cannot remove nftables table inet %s: nft is not installed", TableName)
		}
		if _, err := h.Run.Run(ctx, nil, "nft", "delete", "table", "inet", TableName); err != nil {
			if strings.Contains(err.Error(), "No such file or directory") {
				return nil // already gone
			}
			return err
		}
		rem.Removed = append(rem.Removed, "nftables table inet "+TableName)
		return nil
	case KindBlock, KindLine:
		return h.undoText(e, rem)
	case KindJSONKeys:
		return h.undoJSON(m, e, rem)
	}
	return nil
}

// undoText takes the agent's inserted text out of a shared file and lists the foreign settings left.
func (h *Host) undoText(e Entry, rem *Removal) error {
	raw, had, err := h.readFile(e.Path)
	if err != nil || !had {
		return err
	}
	text := string(raw)
	var out, what string
	var foreign []string
	if e.Kind == KindBlock {
		out = stripBlock(text, e.Inserted)
		what = "block amastan-agent proxy in " + e.Path
		foreign = foreignProxyKeys(out)
	} else {
		out = stripLine(text, e.Inserted)
		what = "line " + strings.TrimSpace(e.Inserted) + " in " + e.Path
		foreign = foreignProfileLines(out)
	}
	for _, f := range foreign {
		rem.Left = append(rem.Left, e.Path+": "+f+" (foreign, kept)")
	}
	if out == text {
		return nil
	}
	rem.Removed = append(rem.Removed, what)
	// A dconf profile the agent created also holds the user-db line it wrote with it.
	if e.Created && (strings.TrimSpace(out) == "" || (e.Kind == KindLine && strings.TrimSpace(out) == "user-db:user")) {
		_, err := h.removeFile(e.Path)
		return err
	}
	_, err = h.writeFile(&Manifest{}, e.Area, e.Path, []byte(out))
	return err
}

// undoJSON takes the agent's policies out of a JSON policy file and puts back the foreign values
// they replaced. A file the agent created that ends empty is removed; a foreign file that ends with
// exactly its original policies gets its original bytes back.
func (h *Host) undoJSON(m *Manifest, e Entry, rem *Removal) error {
	created := m.agentCreated(e.Path)
	m.drop(e.Area, e.Kind, e.Path)
	for _, f := range foreignPolicyFiles(h, e.Path) {
		rem.Left = append(rem.Left, f+" (foreign policy file, kept)")
	}
	raw, had, err := h.readFile(e.Path)
	if err != nil || !had {
		return err
	}
	doc, container, err := policyContainer(e.Path, raw)
	if err != nil {
		return err
	}
	for _, k := range e.Keys {
		delete(container, k)
		if prior, ok := e.Prior[k]; ok {
			var v any
			if json.Unmarshal(prior, &v) == nil {
				container[k] = v
			}
		}
	}
	rem.Removed = append(rem.Removed, "policies "+strings.Join(e.Keys, ", ")+" in "+e.Path)
	var foreign []string
	for k := range container {
		if m.owner(e.Path, k) == "" {
			foreign = append(foreign, k)
		}
	}
	sort.Strings(foreign)
	if len(foreign) > 0 && m.keysEntries(e.Path) == 0 {
		rem.Left = append(rem.Left, e.Path+": "+strings.Join(foreign, ", ")+" (foreign policies, kept)")
	}
	if len(container) == 0 && created && m.keysEntries(e.Path) == 0 {
		ok, err := h.removeFile(e.Path)
		if ok {
			rem.Removed = append(rem.Removed, "file "+e.Path)
		}
		return err
	}
	if e.Original != "" {
		if orig, _, err := policyContainer(e.Path, []byte(e.Original)); err == nil && sameJSON(orig, doc) {
			_, err := h.writeFile(&Manifest{}, e.Area, e.Path, []byte(e.Original))
			return err
		}
	}
	out, err := marshalPolicy(doc)
	if err != nil {
		return err
	}
	_, err = h.writeFile(&Manifest{}, e.Area, e.Path, out)
	return err
}

// unique keeps the first of each line, in order.
func unique(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sameJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// restartSnapd makes snapd read /etc/environment again (its unit loads it with EnvironmentFile=),
// so snap keeps working through the proxy, or without it after an uninstall. systemctl try-restart
// only restarts a running snapd. A failure is logged with what it means; the proxy itself is set.
func (h *Host) restartSnapd(ctx context.Context) {
	if !h.Run.Has("snap") || !h.Run.Has("systemctl") {
		return
	}
	if _, err := h.Run.Run(ctx, nil, "systemctl", "try-restart", "snapd.service"); err != nil {
		log.Printf("swg-agent proxy: snapd restart failed, snapd reads the new /etc/environment at its next start: %v", err)
	}
}
