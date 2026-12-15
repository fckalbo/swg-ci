// Package plan is the setup apply engine. Plan() is dry-run; Apply() is in apply.go.
package plan

import (
	"fmt"
	"strings"
)

// Current is observed host state. Tests inject a fake; D-9 never mutates it.
type Current struct {
	Hostname            string
	Timezone            string
	NTP                 []string
	AdminFQDN           string
	AdminUser           string
	ConsoleUser         string
	Inspection          string
	AdminUICert         string
	DataDisk            string
	RetentionDays       int
	RetentionCapPercent int
	BackupType          string
	BackupPath          string
	NetMode             string
	MgmtNIC             string
	DataNIC             string
	MgmtAddr            string
	DataAddr            string
	Gateway             string
	// W4-HW-a network extras (for NetworkChanged / re-apply).
	MgmtMAC         string
	DataMAC         string
	MgmtVLAN        int
	DataVLAN        int
	MgmtMTU         int
	DataMTU         int
	MgmtBondMode    string
	MgmtBondMembers []string
	DataBondMode    string
	DataBondMembers []string
}

// Desired is the answers.yaml intent. No password fields.
type Desired struct {
	Hostname            string
	Timezone            string
	NTP                 []string
	AdminFQDN           string
	AdminUser           string
	ConsoleUser         string
	Inspection          string
	AdminUICert         string
	DataDisk            string
	RetentionDays       int
	RetentionCapPercent int
	BackupType          string
	BackupPath          string
	NetMode             string
	MgmtNIC             string
	DataNIC             string
	MgmtAddr            string
	DataAddr            string
	Gateway             string
	DNS                 []string
	FailMode            string
	StartPolicy         string

	// W4-HW-a network extras. Empty MAC / zero VLAN / zero MTU / empty bond = legacy name-only render.
	LookupMAC       bool   // when true, resolve MACs from sysfs (fail closed if missing)
	MgmtMAC         string // optional explicit MAC; also filled by LookupMAC
	DataMAC         string
	MgmtVLAN        int // 0 = none; 1–4094
	DataVLAN        int
	MgmtMTU         int // 0 = none; 1280–9000
	DataMTU         int
	MgmtBondMode    string // active-backup | 802.3ad
	MgmtBondMembers []string
	DataBondMode    string
	DataBondMembers []string
}

// Step is one ordered apply unit. Plan only — no Apply method by design.
type Step interface {
	Name() string
	Plan(cur Current, d Desired) string
}

type identityStep struct{}
type accountsStep struct{}
type certsStep struct{}
type storageStep struct{}
type networkStep struct{}

func (identityStep) Name() string { return "hostname/NTP" }
func (accountsStep) Name() string { return "accounts" }
func (certsStep) Name() string    { return "certificates" }
func (storageStep) Name() string  { return "storage" }
func (networkStep) Name() string  { return "network" }

func (identityStep) Plan(cur Current, d Desired) string {
	return joinDiffs([]string{
		line("hostname", cur.Hostname, d.Hostname),
		line("timezone", cur.Timezone, d.Timezone),
		line("admin_fqdn", cur.AdminFQDN, d.AdminFQDN),
		line("ntp", strings.Join(cur.NTP, ","), strings.Join(d.NTP, ",")),
	})
}

func (accountsStep) Plan(cur Current, d Desired) string {
	return joinDiffs([]string{
		line("admin_user", cur.AdminUser, d.AdminUser),
		line("console_user", cur.ConsoleUser, d.ConsoleUser),
		"  passwords: not in answers.yaml (set at apply, later slice)",
	})
}

func (certsStep) Plan(cur Current, d Desired) string {
	return joinDiffs([]string{
		line("inspection_ca", cur.Inspection, d.Inspection),
		line("admin_ui_cert", cur.AdminUICert, d.AdminUICert),
	})
}

func (storageStep) Plan(cur Current, d Desired) string {
	return joinDiffs([]string{
		line("data_disk", cur.DataDisk, d.DataDisk),
		line("retention_days", fmt.Sprint(cur.RetentionDays), fmt.Sprint(d.RetentionDays)),
		line("backup", cur.BackupType+" "+cur.BackupPath, d.BackupType+" "+d.BackupPath),
	})
}

func (networkStep) Plan(cur Current, d Desired) string {
	return joinDiffs([]string{
		line("mode", cur.NetMode, d.NetMode),
		line("mgmt_nic", cur.MgmtNIC, d.MgmtNIC),
		line("data_nic", cur.DataNIC, d.DataNIC),
		line("mgmt_addr", cur.MgmtAddr, d.MgmtAddr),
		line("data_addr", cur.DataAddr, d.DataAddr),
		line("gateway", cur.Gateway, d.Gateway),
	})
}

// Steps is the apply order: identity → accounts → certs → storage → network last.
func Steps() []Step {
	return []Step{identityStep{}, accountsStep{}, certsStep{}, storageStep{}, networkStep{}}
}

// All renders a human-readable dry-run. Nothing is applied.
func All(cur Current, d Desired) string {
	var b strings.Builder
	b.WriteString("dry-run plan (nothing applied)\n")
	for _, s := range Steps() {
		b.WriteString(fmt.Sprintf("\n[%s]\n", s.Name()))
		diff := s.Plan(cur, d)
		if strings.TrimSpace(diff) == "" {
			b.WriteString("  (no change)\n")
			continue
		}
		b.WriteString(diff)
		if !strings.HasSuffix(diff, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func line(field, have, want string) string {
	if have == want {
		return ""
	}
	if have == "" {
		have = "(unset)"
	}
	if want == "" {
		want = "(unset)"
	}
	return fmt.Sprintf("  %s: %s -> %s", field, have, want)
}

func joinDiffs(parts []string) string {
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "\n") + "\n"
}
