package plan

import (
	"fmt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"strings"
)

// Runner executes one amastan-priv verb. Tests inject a recorder; live uses ExecRunner.
type Runner interface {
	Run(verb string, args ...string) error
}

// Recorded is one privileged call.
type Recorded struct {
	Verb string
	Args []string
}

// FakeRunner records verbs and can fail probe-gateway or arbitrary steps.
type FakeRunner struct {
	Calls          []Recorded
	FailGateway    bool
	FailAtVerb     string
	RollbackCalls  int
	RestoredVerbs  []string
	SnapshotBefore bool
}

func (f *FakeRunner) Run(verb string, args ...string) error {
	f.Calls = append(f.Calls, Recorded{Verb: verb, Args: append([]string{}, args...)})
	// Refuse exactly what the real amastan-priv refuses, so a fake run can never
	// pass with a verb or key the appliance would reject (r1-rc8 review B3).
	if err := priv.Parse(verb, args); err != nil {
		return err
	}
	if verb == f.FailAtVerb {
		return fmt.Errorf("injected failure at %s", verb)
	}
	if verb == "netplan-apply" && f.FailGateway {
		return fmt.Errorf("gateway unreachable during netplan try")
	}
	if verb == "netplan-rollback" {
		f.RollbackCalls++
	}
	return nil
}

func gatewayHost(cidr string) string {
	s := strings.TrimSpace(cidr)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func runtimeSets(d Desired) []string {
	out := []string{}
	if d.AdminFQDN != "" {
		out = append(out, "SWG_ADMIN_FQDN="+d.AdminFQDN)
	}
	if d.FailMode != "" {
		out = append(out, "FAIL_MODE="+d.FailMode)
	}
	if d.StartPolicy != "" {
		out = append(out, "START_POLICY="+d.StartPolicy)
	}
	if d.Inspection != "" {
		out = append(out, "CERT_INSPECTION="+d.Inspection)
	}
	if d.RetentionDays > 0 {
		out = append(out, fmt.Sprintf("RETENTION_DAYS=%d", d.RetentionDays))
	}
	if d.RetentionCapPercent > 0 {
		out = append(out, fmt.Sprintf("RETENTION_DISK_PERCENT=%d", d.RetentionCapPercent))
	}
	return out
}

type applyTx struct {
	runner         Runner
	fake           *FakeRunner
	applied        []string
	networkTouched bool
}

func (t *applyTx) run(verb string, args ...string) error {
	t.applied = append(t.applied, verb)
	if strings.HasPrefix(verb, "netplan-") {
		t.networkTouched = true
	}
	return t.runner.Run(verb, args...)
}

func (t *applyTx) rollbackAll() error {
	if t.fake != nil {
		t.fake.RestoredVerbs = append([]string{}, t.applied...)
		if t.networkTouched {
			return t.runner.Run("netplan-rollback", NetplanPath)
		}
		return nil
	}
	if err := t.runner.Run("apply-rollback"); err != nil {
		return fmt.Errorf("rollback incomplete: %w", err)
	}
	return nil
}

// Apply runs identity → accounts → runtime flags → network last (transactional).
func Apply(cur Current, d Desired, r Runner) (applied []string, err error) {
	if r == nil {
		return nil, fmt.Errorf("apply: no priv runner")
	}
	tx := &applyTx{runner: r}
	if f, ok := r.(*FakeRunner); ok {
		tx.fake = f
	}
	networkChange := NetworkChanged(cur, d)
	if networkChange {
		if err := WriteNetworkStaging(d); err != nil {
			return nil, fmt.Errorf("network staging: %w", err)
		}
	}
	if d.Hostname != "" && d.Hostname != cur.Hostname {
		if err = tx.run("set-hostname", d.Hostname); err != nil {
			_ = tx.rollbackAll()
			return tx.applied, fmt.Errorf("step set-hostname failed: %w", err)
		}
	}
	if d.Timezone != "" && d.Timezone != cur.Timezone {
		if err = tx.run("set-timezone", d.Timezone); err != nil {
			_ = tx.rollbackAll()
			return tx.applied, fmt.Errorf("step set-timezone failed: %w", err)
		}
	}
	if len(d.NTP) > 0 && !ntpEqual(cur.NTP, d.NTP) {
		if err = tx.run("set-ntp", d.NTP...); err != nil {
			_ = tx.rollbackAll()
			return tx.applied, fmt.Errorf("step set-ntp failed: %w", err)
		}
	}
	if d.ConsoleUser != "" {
		if err = tx.run("user-ensure", d.ConsoleUser); err != nil {
			_ = tx.rollbackAll()
			return tx.applied, fmt.Errorf("step user-ensure failed: %w", err)
		}
	}
	for _, kv := range runtimeSets(d) {
		if err = tx.run("runtime-set", kv); err != nil {
			_ = tx.rollbackAll()
			return tx.applied, fmt.Errorf("step runtime-set failed: %w", err)
		}
	}
	if networkChange {
		if err = tx.run("netplan-write", NetplanPath); err != nil {
			_ = tx.rollbackAll()
			return tx.applied, fmt.Errorf("step netplan-write failed: %w", err)
		}
		if err = tx.run("netplan-apply", NetplanPath); err != nil {
			_ = tx.rollbackAll()
			return tx.applied, fmt.Errorf("step netplan-apply failed: %w", err)
		}
	}
	return tx.applied, nil
}

func ntpEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
