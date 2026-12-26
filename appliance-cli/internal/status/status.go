// Package status implements the read-only `amastan status` command.
package status

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/buildinfo"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
)

const (
	FieldOK          = "ok"
	FieldUnavailable = "unavailable"
	FieldStale       = "stale"
	SelfTestMaxAge   = 24 * time.Hour
)

// Field explicitly distinguishes a collected value from missing or stale data.
type Field[T any] struct {
	Value  *T     `json:"value"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type ServiceCounts struct {
	Total      int `json:"total"`
	Running    int `json:"running"`
	Unhealthy  int `json:"unhealthy"`
	Restarting int `json:"restarting"`
	Stopped    int `json:"stopped"`
	// Completed: exited with code 0 and not restarted, i.e. one-shot init jobs
	// (mongo-rs-init, keycloak-init, goblin-volume-init...). A crashed service with
	// a restart policy shows as Restarting; rc18 showed these as "4 stopped" in red.
	Completed int `json:"completed"`
}

type SelfTestSummary struct {
	StartedAt  time.Time      `json:"started_at"`
	AgeSeconds int64          `json:"age_seconds"`
	Summary    map[string]int `json:"summary"`
}

type LicenceObservation struct {
	Status     string    `json:"status"`
	ObservedAt time.Time `json:"observed_at"`
}

type Resources struct {
	CPUCount             Field[int]     `json:"cpu_count"`
	Load1                Field[float64] `json:"load_1m"`
	MemoryTotalBytes     Field[uint64]  `json:"memory_total_bytes"`
	MemoryAvailableBytes Field[uint64]  `json:"memory_available_bytes"`
	RootDiskUsedPercent  Field[float64] `json:"root_disk_used_percent"`
	UptimeSeconds        Field[float64] `json:"uptime_seconds"`
}

// Report is the stable JSON schema returned by `amastan status --json`.
type Report struct {
	SchemaVersion int                       `json:"schema_version"`
	GeneratedAt   time.Time                 `json:"generated_at"`
	Layout        Field[string]             `json:"layout"`
	ManagementIP  Field[string]             `json:"management_ip"`
	DataIP        Field[string]             `json:"data_ip"`
	Version       Field[string]             `json:"version"`
	Services      Field[ServiceCounts]      `json:"services"`
	SelfTest      Field[SelfTestSummary]    `json:"last_selftest"`
	Licence       Field[LicenceObservation] `json:"last_licence_observation"`
	Resources     Resources                 `json:"resources"`
	// SafeBrowsing is the Goblin hold amastan-stack-up recorded (W9 Goblin hold bell). Human output
	// only: the --json schema (version 1) keeps its keys.
	SafeBrowsing Field[string] `json:"-"`
	// ManagementEgress is the host firewall's management egress state (W9 rule 7 notices), as the host
	// agent judges it. Human output only, like SafeBrowsing.
	ManagementEgress Field[string] `json:"-"`
}

// GoblinHoldMaxBytes bounds the hold file amastan-stack-up writes (config/goblin/session-bridge-hold.json).
const GoblinHoldMaxBytes = 4096

var goblinHoldReasons = map[string]bool{
	"bridge_in_use": true, "bridge_unknown": true, "bridge_stop_failed": true,
	"bridge_remove_failed": true, "bridge_remake_failed": true, "bridge_icc_still_on": true,
}

// goblinOwnStops: what the hold's stop of this stack's own Goblin did; true for the exact values that
// mean the old Goblin may still run (RULING (CTO) W9 HOLD-BELL OWN_STOP).
var goblinOwnStops = map[string]bool{
	"stopped": false, "none_running": false, "stop_failed": true, "list_failed": true, "project_unknown": true,
}

// goblinHoldSupportLabel (FINDING W9-HOLD-STEPS-NO-SHELL / RULING 1): a shipped box gives the customer no
// shell, so the detail and the commands come only after this label (the tty1 console's menu 4 is
// "Support access": internal/console/menu.go).
const goblinHoldSupportLabel = "For Amastan support (support access, console menu 4): "

// grok review (W9 HOLD-BELL): config/goblin is the sidecar uid's (lib-stack-prepare.sh), so only root's
// hold file (the writer: amastan-stack.service runs amastan-stack-up as root) with no group or other
// write bit is read. Tests patch goblinHoldOwnerUID; no switch relaxes it.
var goblinHoldOwnerUID uint32 = 0

// goblinHoldShellWords is the writer's rule for the customer step (FINDING W9-HOLD-STEPS-NO-SHELL),
// checked again on read: a hit gives goblinHoldSupportStep.
var goblinHoldShellWords = regexp.MustCompile(`(?i)docker|systemctl|journalctl|stack`)

const goblinHoldSupportStep = "contact Amastan support; safe browsing stays off until Amastan support fixes it"

// readGoblinHoldFile reads the hold file following no symlink: a regular file owned by
// goblinHoldOwnerUID, not writable by group or other, at most GoblinHoldMaxBytes (+1 read to see more).
func readGoblinHoldFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != goblinHoldOwnerUID {
		return nil, errors.New("not owned by root")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("writable by group or other")
	}
	return io.ReadAll(io.LimitReader(f, GoblinHoldMaxBytes+1))
}

// Dependencies makes collection deterministic and permits tests without Docker or host access.
type Dependencies struct {
	ReadFile func(string) ([]byte, error)
	// ReadHold reads the Goblin hold file (default readGoblinHoldFile: no symlink, root's, no group or
	// other write).
	ReadHold       func(string) ([]byte, error)
	LoadRuntimeEnv func(string) (map[string]string, string)
	Exec           func(string, ...string) ([]byte, error)
	Statfs         func(string) (float64, error)
	NumCPU         func() int
	Now            func() time.Time
}

func DefaultDependencies() Dependencies {
	project, _ := selftest.ResolveOperability(selftest.DefaultInstallRoot())
	runner := selftest.NewRunner(project, "", "")
	return Dependencies{
		ReadFile: os.ReadFile,
		ReadHold: readGoblinHoldFile,
		LoadRuntimeEnv: func(root string) (map[string]string, string) {
			return selftest.LoadRuntimeEnv(selftest.RuntimeEnvPaths(root))
		},
		Exec: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).Output()
		},
		Statfs: runner.Statfs,
		NumCPU: runtime.NumCPU,
		Now:    time.Now,
	}
}

// Collect builds a report using only explicitly selected, non-secret runtime fields.
func Collect(root, stateDir string, deps Dependencies) Report {
	deps = withDefaults(deps)
	now := deps.Now().UTC()
	report := Report{
		SchemaVersion: 1,
		GeneratedAt:   now,
	}

	env, envPath := deps.LoadRuntimeEnv(root)
	if envPath == "" {
		report.Layout = unavailable[string]("runtime configuration was not found")
		report.ManagementIP = unavailable[string]("runtime configuration was not found")
		report.DataIP = unavailable[string]("runtime configuration was not found")
	} else {
		report.Layout = layoutField(env["SWG_LAYOUT"])
		report.ManagementIP = ipField(env["SWG_MGMT_IP"], "management")
		report.DataIP = ipField(env["SWG_DATA_IP"], "data")
	}
	report.Version = versionField(deps.ReadFile)
	composeProject, _ := selftest.ResolveOperability(root)
	report.Services = collectServices(deps.Exec, composeProject)
	report.SelfTest, report.Licence = collectSelfTest(selftestPath(root, stateDir), now, deps.ReadFile)
	report.Resources = collectResources(deps)
	report.SafeBrowsing = safeBrowsingField(filepath.Join(root, "config", "goblin", "session-bridge-hold.json"), deps.ReadHold)
	report.ManagementEgress = managementEgressField(deps.ReadFile)
	return report
}

// managementEgressField reads the file the host firewall writes with the host agent's own judgement
// (agent.MgmtEgressFromRead: the GET /v1/net/mgmt-egress answer the sidecar asks for, notify_path.py:176),
// so it needs neither the agent's socket nor its token. Anything it cannot judge is unreadable, never ready.
func managementEgressField(readFile func(string) ([]byte, error)) Field[string] {
	raw, err := readFile(agent.DefaultMgmtEgressState)
	answer := agent.MgmtEgressFromRead(raw, err)
	reason, _ := answer["reason"].(string)
	if hasControl(reason) {
		reason = "reason not printable"
	}
	switch answer["state"] {
	case "ready":
		return available("ready")
	case "degraded":
		return available("degraded (failing; traffic still leaves, and stops if it does not recover)")
	case "not_ready":
		return available("not ready (" + reason + "): SIEM export, alert notices, chat, relay mail and the company sign-in cannot leave")
	}
	return unavailable[string](reason)
}

// safeBrowsingField reads the Goblin hold amastan-stack-up recorded. It is advice: it says a hold was
// recorded, never that it is the cause now (the Services line has the live state). No file is "no hold
// recorded"; a file that cannot be read or is not a valid hold is "hold file unreadable", never "no hold".
func safeBrowsingField(path string, readFile func(string) ([]byte, error)) Field[string] {
	unreadable := Field[string]{Status: FieldUnavailable, Reason: "hold file unreadable (" + path + ")"}
	data, err := readFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return available("no hold recorded")
	}
	if err != nil || len(data) > GoblinHoldMaxBytes {
		return unreadable
	}
	// The cleared marker {"held":false} (a start that could not remove a hold left it) is no hold.
	var marker struct {
		Held *bool `json:"held"`
	}
	mdec := json.NewDecoder(bytes.NewReader(data))
	mdec.DisallowUnknownFields()
	if mdec.Decode(&marker) == nil && marker.Held != nil && !*marker.Held {
		if _, err := mdec.Token(); errors.Is(err, io.EOF) {
			return available("no hold recorded")
		}
	}
	var hold struct {
		Held         *bool   `json:"held"`
		Reason       *string `json:"reason"`
		Detail       *string `json:"detail"`
		Since        *string `json:"since"`
		Release      *string `json:"release"`
		AdminSteps   *string `json:"admin_steps"`
		SupportSteps *string `json:"support_steps"`
		OwnStop      *string `json:"own_stop"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hold); err != nil {
		return unreadable
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return unreadable
	}
	if hold.Held == nil || !*hold.Held || hold.Reason == nil || !goblinHoldReasons[*hold.Reason] ||
		hold.Detail == nil || hold.Since == nil || hold.Release == nil || hold.AdminSteps == nil || hold.SupportSteps == nil ||
		hold.OwnStop == nil {
		return unreadable
	}
	ownStopFailed, knownOwnStop := goblinOwnStops[*hold.OwnStop]
	if !knownOwnStop {
		return unreadable
	}
	since, err := time.Parse("2006-01-02T15:04:05Z", *hold.Since)
	if err != nil || since.Format("2006-01-02T15:04:05Z") != *hold.Since {
		return unreadable
	}
	detail, steps := strings.TrimSpace(*hold.Detail), strings.TrimSpace(*hold.AdminSteps)
	support := strings.TrimSpace(*hold.SupportSteps)
	if detail == "" || steps == "" || support == "" || hasControl(detail+steps+support+*hold.Release) {
		return unreadable
	}
	if goblinHoldShellWords.MatchString(steps) {
		steps = goblinHoldSupportStep // a shipped box gives the customer no shell
	}
	head := "a hold was recorded at " + *hold.Since
	if ownStopFailed {
		head += ", but the old safe browser could not be stopped and may still be running"
	}
	return available(head + " (own Goblin stop: " + *hold.OwnStop + "). To fix: " + steps + ". " +
		goblinHoldSupportLabel + detail + ". " + support)
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}

// versionField reports the version linked into this binary by the image build,
// else the image version the build records in /etc/amastan/image-policy.
func versionField(readFile func(string) ([]byte, error)) Field[string] {
	if v := strings.TrimSpace(buildinfo.Version); v != "" {
		return available(v)
	}
	if data, err := readFile(buildinfo.ImagePolicyPath); err == nil {
		if v := buildinfo.VersionFromImagePolicy(data); v != "" {
			return available(v)
		}
	}
	return unavailable[string]("version is not embedded in this build and " + buildinfo.ImagePolicyPath + " has none")
}

func withDefaults(deps Dependencies) Dependencies {
	defaults := DefaultDependencies()
	if deps.ReadFile == nil {
		deps.ReadFile = defaults.ReadFile
	}
	if deps.ReadHold == nil {
		deps.ReadHold = defaults.ReadHold
	}
	if deps.LoadRuntimeEnv == nil {
		deps.LoadRuntimeEnv = defaults.LoadRuntimeEnv
	}
	if deps.Exec == nil {
		deps.Exec = defaults.Exec
	}
	if deps.Statfs == nil {
		deps.Statfs = defaults.Statfs
	}
	if deps.NumCPU == nil {
		deps.NumCPU = defaults.NumCPU
	}
	if deps.Now == nil {
		deps.Now = defaults.Now
	}
	return deps
}

func layoutField(layout string) Field[string] {
	switch layout {
	case "lite", "standard", "ha":
		return available(layout)
	case "":
		return unavailable[string]("layout is not configured")
	default:
		return unavailable[string]("layout value is not recognized")
	}
}

func ipField(value, plane string) Field[string] {
	if net.ParseIP(value) == nil {
		return unavailable[string](plane + " IP is not configured or is invalid")
	}
	return available(value)
}

func collectServices(execFn func(string, ...string) ([]byte, error), composeProject string) Field[ServiceCounts] {
	if strings.TrimSpace(composeProject) == "" {
		composeProject = "swg-project"
	}
	out, err := execFn("docker", "ps", "-a", "--filter", "label=com.docker.compose.project="+composeProject,
		"--format", "{{.Names}}\t{{.Status}}")
	if err != nil {
		return unavailable[ServiceCounts]("Docker service status is unavailable to this user")
	}
	counts, err := ParseServices(string(out))
	if err != nil {
		return unavailable[ServiceCounts]("Docker returned an unreadable service list")
	}
	return available(counts)
}

// ParseServices parses the fixed Docker ps format used by the status collector.
func ParseServices(output string) (ServiceCounts, error) {
	var counts ServiceCounts
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		_, status, ok := strings.Cut(line, "\t")
		if !ok || status == "" {
			return ServiceCounts{}, errors.New("malformed container status")
		}
		counts.Total++
		switch {
		case strings.HasPrefix(status, "Up") && strings.Contains(status, "(unhealthy)"):
			counts.Unhealthy++
		case strings.HasPrefix(status, "Up"):
			counts.Running++
		case strings.HasPrefix(status, "Restarting"):
			counts.Restarting++
		case strings.HasPrefix(status, "Exited (0)"):
			counts.Completed++
		default:
			counts.Stopped++
		}
	}
	if err := scanner.Err(); err != nil {
		return ServiceCounts{}, err
	}
	return counts, nil
}

func collectSelfTest(path string, now time.Time, readFile func(string) ([]byte, error)) (Field[SelfTestSummary], Field[LicenceObservation]) {
	data, err := readFile(path)
	if err != nil {
		reason := "no self-test report is available"
		return unavailable[SelfTestSummary](reason), unavailable[LicenceObservation](reason)
	}
	var report selftest.Report
	if err := json.Unmarshal(data, &report); err != nil || report.Version != 1 || report.StartedAt.IsZero() {
		reason := "self-test report is invalid"
		return unavailable[SelfTestSummary](reason), unavailable[LicenceObservation](reason)
	}
	age := now.Sub(report.StartedAt)
	if age < 0 {
		reason := "self-test report timestamp is in the future"
		return unavailable[SelfTestSummary](reason), unavailable[LicenceObservation](reason)
	}
	summary := SelfTestSummary{
		StartedAt:  report.StartedAt.UTC(),
		AgeSeconds: int64(age.Seconds()),
		Summary:    filteredSummary(report.Summary),
	}
	summaryStatus := FieldOK
	summaryReason := ""
	if age > SelfTestMaxAge {
		summaryStatus = FieldStale
		summaryReason = "self-test report is older than 24 hours"
	}
	selftestField := Field[SelfTestSummary]{Value: &summary, Status: summaryStatus, Reason: summaryReason}
	for _, check := range report.Checks {
		if check.ID == "ST-09" {
			observation := LicenceObservation{
				Status:     check.Status,
				ObservedAt: report.StartedAt.UTC(),
			}
			return selftestField, Field[LicenceObservation]{
				Value:  &observation,
				Status: summaryStatus,
				Reason: summaryReason,
			}
		}
	}
	return selftestField, unavailable[LicenceObservation]("self-test report contains no licence observation")
}

func filteredSummary(in map[string]int) map[string]int {
	out := map[string]int{}
	for _, key := range []string{selftest.Pass, selftest.Warn, selftest.Fail, selftest.Skip} {
		if count, ok := in[key]; ok {
			out[key] = count
		}
	}
	return out
}

func collectResources(deps Dependencies) Resources {
	result := Resources{
		CPUCount:             available(deps.NumCPU()),
		Load1:                unavailable[float64]("load average is unavailable"),
		MemoryTotalBytes:     unavailable[uint64]("memory information is unavailable"),
		MemoryAvailableBytes: unavailable[uint64]("memory information is unavailable"),
		RootDiskUsedPercent:  unavailable[float64]("root filesystem information is unavailable"),
		UptimeSeconds:        unavailable[float64]("uptime is unavailable"),
	}
	if data, err := deps.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if load, err := strconv.ParseFloat(fields[0], 64); err == nil && finiteNonNegative(load) {
				result.Load1 = available(load)
			}
		}
	}
	if data, err := deps.ReadFile("/proc/meminfo"); err == nil {
		total, availableMemory, ok := parseMemory(data)
		if ok {
			result.MemoryTotalBytes = available(total)
			result.MemoryAvailableBytes = available(availableMemory)
		}
	}
	if data, err := deps.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) > 0 {
			if uptime, err := strconv.ParseFloat(fields[0], 64); err == nil && finiteNonNegative(uptime) {
				result.UptimeSeconds = available(uptime)
			}
		}
	}
	if percent, err := deps.Statfs("/"); err == nil && percent >= 0 && percent <= 100 {
		result.RootDiskUsedPercent = available(percent)
	}
	return result
}

func finiteNonNegative(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0
}

func parseMemory(data []byte) (totalBytes, availableBytes uint64, ok bool) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	var totalKB, availableKB uint64
	var hasTotal, hasAvailable bool
	for scanner.Scan() {
		key, value, found := strings.Cut(scanner.Text(), ":")
		if !found {
			continue
		}
		fields := strings.Fields(value)
		if len(fields) < 2 || fields[1] != "kB" {
			continue
		}
		number, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "MemTotal":
			totalKB = number
			hasTotal = true
		case "MemAvailable":
			availableKB = number
			hasAvailable = true
		}
	}
	if scanner.Err() != nil || !hasTotal || !hasAvailable || totalKB == 0 {
		return 0, 0, false
	}
	return totalKB * 1024, availableKB * 1024, true
}

func selftestPath(root, stateDir string) string {
	if stateDir != "" {
		return filepath.Join(stateDir, "last.json")
	}
	if selftest.RunningAsRoot() {
		return "/var/lib/amastan/selftest/last.json"
	}
	return filepath.Join(root, "var", "selftest", "last.json")
}

func available[T any](value T) Field[T] {
	return Field[T]{Value: &value, Status: FieldOK, Reason: ""}
}

func unavailable[T any](reason string) Field[T] {
	return Field[T]{Value: nil, Status: FieldUnavailable, Reason: reason}
}

func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print machine-readable JSON")
	root := fs.String("root", selftest.DefaultInstallRoot(), "project directory")
	stateDir := fs.String("state-dir", "", "self-test state directory (default depends on installation)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: amastan status [--json] [--root DIR] [--state-dir DIR]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fs.Usage()
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "status: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return 2
	}
	report := Collect(*root, *stateDir, Dependencies{})
	if *asJSON {
		if err := json.NewEncoder(stdout).Encode(report); err != nil {
			fmt.Fprintf(stderr, "status: could not write report: %v\n", err)
			return 3
		}
		return 0
	}
	if _, err := fmt.Fprint(stdout, Human(report)); err != nil {
		fmt.Fprintf(stderr, "status: could not write report: %v\n", err)
		return 3
	}
	return 0
}

func Human(report Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Amastan appliance status (generated %s)\n", report.GeneratedAt.Format(time.RFC3339))
	writeField(&b, "Layout", report.Layout)
	writeField(&b, "Management IP", report.ManagementIP)
	writeField(&b, "Data IP", report.DataIP)
	writeField(&b, "Version", report.Version)
	writeField(&b, "Services", report.Services)
	writeSafeBrowsing(&b, report.SafeBrowsing)
	writeManagementEgress(&b, report.ManagementEgress)
	writeField(&b, "Last self-test", report.SelfTest)
	writeField(&b, "Last licence observation", report.Licence)
	writeField(&b, "CPU count", report.Resources.CPUCount)
	writeField(&b, "Load (1m)", report.Resources.Load1)
	writeField(&b, "Memory total (bytes)", report.Resources.MemoryTotalBytes)
	writeField(&b, "Memory available (bytes)", report.Resources.MemoryAvailableBytes)
	writeField(&b, "Root disk used (%)", report.Resources.RootDiskUsedPercent)
	writeField(&b, "Uptime (seconds)", report.Resources.UptimeSeconds)
	return b.String()
}

func writeField[T any](b *strings.Builder, name string, field Field[T]) {
	if field.Status == FieldOK || field.Status == FieldStale {
		value, _ := json.Marshal(field.Value)
		text := strings.Trim(string(value), `"`)
		fmt.Fprintf(b, "%s: %s", name, text)
		if field.Status == FieldStale {
			fmt.Fprintf(b, " (stale: %s)", field.Reason)
		}
		fmt.Fprintln(b)
		return
	}
	fmt.Fprintf(b, "%s: unavailable (%s)\n", name, field.Reason)
}

// writeSafeBrowsing prints the hold line as it reads ("unavailable" would say safe browsing is down).
func writeSafeBrowsing(b *strings.Builder, field Field[string]) {
	switch {
	case field.Value != nil:
		fmt.Fprintf(b, "Safe browsing: %s\n", *field.Value)
	case field.Reason != "":
		fmt.Fprintf(b, "Safe browsing: %s\n", field.Reason)
	}
}

// writeManagementEgress prints "unreadable (...)" for a state it could not judge, never "unavailable"
// (which would read as the egress being down) and never "ready".
func writeManagementEgress(b *strings.Builder, field Field[string]) {
	if field.Value != nil {
		fmt.Fprintf(b, "Management egress: %s\n", *field.Value)
		return
	}
	fmt.Fprintf(b, "Management egress: unreadable (%s)\n", field.Reason)
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
