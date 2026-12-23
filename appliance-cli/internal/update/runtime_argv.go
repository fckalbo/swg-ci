package update

// W9 UPDATE-ARGV (design w9-1-siem-tls §14.17, §14.18 item 3): an update rebuilds the compose
// argv the box stored in runtime.env with the newly installed builder, so an updated box runs
// the same compose set as a fresh install of the release; the rollback point keeps the previous
// line and both rollbacks put it back.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	keyComposeCmd     = "SWG_COMPOSE_CMD"
	keyModulesEnabled = "SWG_MODULES_ENABLED"
	communityProject  = "amastan-community"
	maxRuntimeEnv     = 1 << 20
)

// RuntimeArgv is the stored compose line of a box (runtime.env), kept in the rollback point as
// point.json "runtime_argv". An empty ModulesEnabled means the key was not in the file.
type RuntimeArgv struct {
	ComposeCmd     string `json:"compose_cmd"`
	ModulesEnabled string `json:"modules_enabled,omitempty"`
}

var storedPackFile = regexp.MustCompile(`(?:^|\s)-f\s+compose/packs/([a-z0-9]+)-pack\.yml(?:\s|$)`)

// readRuntimeArgv returns the stored line, or nil when runtime.env has no SWG_COMPOSE_CMD (or does
// not exist): nothing to keep.
func readRuntimeArgv(path string) (*RuntimeArgv, error) {
	env, err := stackenv.ParseDotenv(path)
	if err != nil {
		return nil, fmt.Errorf("update: read %s: %w", path, err)
	}
	cmd := strings.TrimSpace(env[keyComposeCmd])
	if cmd == "" {
		return nil, nil
	}
	return &RuntimeArgv{ComposeCmd: cmd, ModulesEnabled: strings.TrimSpace(env[keyModulesEnabled])}, nil
}

// RebuildCommunityArgv rebuilds SWG_COMPOSE_CMD and SWG_MODULES_ENABLED in runtimeEnv from the
// box's stored choices (pack, modules, scheme, SSO), with the builder installed under
// installRoot, and returns the previous line (nil when runtime.env stores none). runtime.env is
// written last, in one atomic rename, so any earlier failure leaves it unchanged.
func RebuildCommunityArgv(runtimeEnv, installRoot string) (*RuntimeArgv, error) {
	env, err := stackenv.ParseDotenv(runtimeEnv)
	if err != nil {
		return nil, fmt.Errorf("update: read %s: %w", runtimeEnv, err)
	}
	prev := &RuntimeArgv{
		ComposeCmd:     strings.TrimSpace(env[keyComposeCmd]),
		ModulesEnabled: strings.TrimSpace(env[keyModulesEnabled]),
	}
	if prev.ComposeCmd == "" {
		// Ruling W9-1 NO-COMPOSE-CMD: "nothing stored" (no Setup yet: amastan-stack does not start
		// without it) only while the egress switch is not on and no slot keeps an argv; otherwise
		// the line was lost and the update stops before compose up (fail closed).
		if why := composeCmdRequired(env); why != "" {
			return nil, fmt.Errorf("update: %s holds no %s, but %s: refusing to restart the stack without it",
				runtimeEnv, keyComposeCmd, why)
		}
		cleanupf("%s holds no %s: no stored compose argv to rebuild", runtimeEnv, keyComposeCmd)
		return nil, nil
	}
	if stackenv.ComposeProjectName(prev.ComposeCmd) != communityProject {
		return nil, fmt.Errorf("update: stored argv is not a Community argv")
	}
	dotenv, err := stackenv.ParseDotenv(stackenv.ProjectDotenvPath(installRoot))
	if err != nil {
		return nil, fmt.Errorf("update: read the stack .env: %w", err)
	}
	deployPack := ""
	if m := storedPackFile.FindStringSubmatch(prev.ComposeCmd); m != nil {
		deployPack = m[1]
	} else {
		deployPack = strings.TrimSpace(dotenv["SWG_PACK"])
	}
	var wizardPack string
	switch deployPack {
	case "lite":
		wizardPack = "community-lite"
	case "community":
		wizardPack = "community"
	default:
		return nil, fmt.Errorf("update: cannot tell which pack this appliance runs (stored %q)", deployPack)
	}
	sso, ok := env[stackenv.SSOEnabledKey]
	if !ok {
		sso = dotenv[stackenv.SSOEnabledKey]
	}
	composeCmd, enabled, err := stackenv.CommunityComposeAndModulesStored(installRoot, wizardPack,
		env["ADMIN_UI_SCHEME"], env["AMASTAN_COMMUNITY_MODULES"], strings.TrimSpace(sso))
	if err != nil {
		return nil, fmt.Errorf("update: rebuild the stored compose argv: %w", err)
	}
	if strings.Contains(composeCmd, "mgmt-egress") {
		// R4g: the overlay is never stored; only the start paths append it.
		return nil, fmt.Errorf("update: the rebuilt argv names the management egress overlay")
	}
	if err := rewriteRuntimeArgv(runtimeEnv, &RuntimeArgv{ComposeCmd: composeCmd, ModulesEnabled: enabled}); err != nil {
		return nil, err
	}
	return prev, nil
}

// MgmtEgressStateLogical is the host firewall's management egress state file
// (packaging/host/firewall/amastan-host-firewall.sh, amastan-egress-state-write). It exists only
// where the host firewall runs the management egress.
const MgmtEgressStateLogical = "/run/amastan/egress/mgmt-egress.json"

// composeCmdRequired says why a missing SWG_COMPOSE_CMD is an error ("" when it is not): the
// management egress is in service on this box (its state file exists, or a runtime.env says
// AMASTAN_MGMT_EGRESS=on), or a rollback slot keeps a stored argv. A state path or a slot that
// cannot be read cannot prove the negative, so it is an error too. The process environment is not
// read: the prep decides the switch per start and it never reaches this process, and an AMASTAN_*
// variable read here would have to be a test-gated one (diskencrypt/amastan-test-env-vars.list).
func composeCmdRequired(runtimeEnv map[string]string) string {
	statePath := priv.PathInRoot(MgmtEgressStateLogical)
	if _, err := os.Stat(statePath); err == nil {
		// Ruling W9-1 EGRESS-FAIL-CLOSED: required in any state; the reason names the one read.
		return "egress state file present: " + egressStateRead(statePath) + " (" + MgmtEgressStateLogical + ")"
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Sprintf("the management egress state cannot be read (%v)", err)
	}
	if strings.TrimSpace(runtimeEnv["AMASTAN_MGMT_EGRESS"]) == "on" {
		return "AMASTAN_MGMT_EGRESS is on in runtime.env"
	}
	for _, slot := range []string{rollbackPointName, previousName} {
		kept, err := slotRuntimeArgv(slot)
		if err != nil {
			return fmt.Sprintf("the %s slot cannot be read (%v)", slot, err)
		}
		if kept != nil && strings.TrimSpace(kept.ComposeCmd) != "" {
			return fmt.Sprintf("the %s slot keeps a stored compose argv", slot)
		}
	}
	return ""
}

// egressStateRead is the "state" the host firewall wrote, or "unknown" when the file cannot be read
// or parsed or names none (the caller fails closed either way).
func egressStateRead(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	var doc struct {
		State string `json:"state"`
	}
	if json.Unmarshal(data, &doc) != nil || !egressStateWord.MatchString(doc.State) {
		return "unknown"
	}
	return doc.State
}

// egressStateWord keeps a written state printable in one log line.
var egressStateWord = regexp.MustCompile(`^[a-z_]{1,32}$`)

// RestoreRuntimeArgv puts a previous line back (a rollback). nil (a point taken before the
// rollback point carried the argv) restores nothing.
func RestoreRuntimeArgv(runtimeEnv string, prev *RuntimeArgv) error {
	if prev == nil {
		return nil
	}
	if strings.TrimSpace(prev.ComposeCmd) == "" {
		return fmt.Errorf("update: the kept compose argv is empty; refusing to write it")
	}
	return rewriteRuntimeArgv(runtimeEnv, prev)
}

// slotRuntimeArgv is the argv a rollback slot kept (nil when it kept none).
func slotRuntimeArgv(slot string) (*RuntimeArgv, error) {
	pm, err := readPointManifest(slot)
	if err != nil || pm == nil {
		return nil, err
	}
	return pm.RuntimeArgv, nil
}

// rewriteRuntimeArgv replaces the two keys' lines in path (other lines byte for byte; a missing
// key is appended, an empty ModulesEnabled removes its line) through a temp file in the same
// directory with the old file's mode and owner, fsync'd, renamed over it, the directory fsync'd.
func rewriteRuntimeArgv(path string, a *RuntimeArgv) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() > maxRuntimeEnv {
		return fmt.Errorf("update: %s is not a regular file of at most %d bytes", path, maxRuntimeEnv)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	want := map[string]string{keyComposeCmd: a.ComposeCmd, keyModulesEnabled: a.ModulesEnabled}
	enc := map[string]string{}
	for k, v := range want {
		if v == "" {
			continue
		}
		e, err := stackenv.FormatDotenvValue(v)
		if err != nil {
			return fmt.Errorf("update: %s: %w", k, err)
		}
		enc[k] = k + "=" + e
	}
	var out bytes.Buffer
	done := map[string]bool{}
	lines := strings.SplitAfter(string(old), "\n")
	for _, line := range lines {
		if line == "" {
			continue
		}
		k, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		k = strings.TrimSpace(k)
		if _, ours := want[k]; ok && ours && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			if !done[k] && enc[k] != "" {
				out.WriteString(enc[k] + "\n")
			}
			done[k] = true
			continue
		}
		out.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			out.WriteByte('\n')
		}
	}
	for _, k := range []string{keyComposeCmd, keyModulesEnabled} {
		if !done[k] && enc[k] != "" {
			out.WriteString(enc[k] + "\n")
		}
	}
	if bytes.Equal(out.Bytes(), old) {
		return nil
	}
	return replaceFileKeepingOwner(path, st, out.Bytes())
}

func replaceFileKeepingOwner(path string, st os.FileInfo, body []byte) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".runtime.env.update.*")
	if err != nil {
		return fmt.Errorf("update: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err = tmp.Write(body); err != nil {
		return fmt.Errorf("update: write %s: %w", tmpName, err)
	}
	if err = tmp.Chmod(st.Mode().Perm()); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && (int(sys.Uid) != os.Getuid() || int(sys.Gid) != os.Getgid()) {
		if err = tmp.Chown(int(sys.Uid), int(sys.Gid)); err != nil {
			return fmt.Errorf("update: keep the owner of %s: %w", path, err)
		}
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("update: %w", err)
	}
	d, derr := os.Open(dir)
	if derr != nil {
		return fmt.Errorf("update: %w", derr)
	}
	defer d.Close()
	if serr := d.Sync(); serr != nil && !errors.Is(serr, syscall.EINVAL) {
		return fmt.Errorf("update: fsync %s: %w", dir, serr)
	}
	return nil
}
