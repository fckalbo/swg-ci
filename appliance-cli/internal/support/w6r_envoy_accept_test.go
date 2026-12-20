package support

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// W6R-ENVOY round 4 (finding W6R-ENVOY-REACH): on a release image the customer cannot set
// AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS (no SSH as amastan, no console page). Amastan support sets it from the
// break-glass menu: `envoy-accept-subnets <list>` (`-` clears). The value is checked with runtime-set's validator
// (priv.ValidateRuntimeValue) before anything runs; the action is audited like every support action, runs
// `amastan-priv runtime-set AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS=<list>` and then restarts the stack the way
// restart-stack does. No other runtime key can be set through the support menu.

const (
	envoyAcceptActionName = "envoy-accept-subnets"
	envoyAcceptRuntimeKey = "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS"
)

func envoyAcceptSharedTable(t *testing.T) (accept, refuse []string) {
	t.Helper()
	path := filepath.Join("..", "..", "..", "tests", "scripts", "fixtures", "w6r_envoy_accept_values.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		BothAccept    []string `json:"both_accept"`
		BothRefuse    []string `json:"both_refuse"`
		GoRefuses     []string `json:"go_refuses_entrypoint_accepts"`
		UnicodeRefuse []string `json:"unicode_refuse"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for _, v := range table.BothAccept {
		if v != "" { // the menu clears with "-": an empty word cannot be typed
			accept = append(accept, v)
		}
	}
	if len(table.UnicodeRefuse) == 0 {
		t.Fatal("unicode_refuse is empty")
	}
	refuse = append(append(append([]string{}, table.BothRefuse...), table.GoRefuses...), table.UnicodeRefuse...)
	return accept, refuse
}

func TestEnvoyAcceptIsASupportActionThatAsksFirst(t *testing.T) {
	a, ok := Lookup(envoyAcceptActionName)
	if !ok {
		t.Fatalf("support menu has no %s action", envoyAcceptActionName)
	}
	if !a.Changes || a.Arg == ArgNone || a.Timeout < 20*time.Minute {
		t.Fatalf("%+v: must ask for confirmation, take the list, and allow a stack restart's time", a)
	}
	for _, want := range []string{"Envoy", "restart"} {
		if !strings.Contains(a.Help, want) {
			t.Errorf("help %q does not say %q", a.Help, want)
		}
	}
}

func TestEnvoyAcceptValidateUsesTheRuntimeSetRules(t *testing.T) {
	accept, refuse := envoyAcceptSharedTable(t)
	for _, v := range append(accept, "-") {
		a, arg, err := Validate([]string{envoyAcceptActionName, v})
		if err != nil || a.Name != envoyAcceptActionName || arg != v {
			t.Errorf("%q: a=%q arg=%q err=%v", v, a.Name, arg, err)
		}
	}
	refuse = append(refuse,
		"", "--", "none", envoyAcceptRuntimeKey+"=192.168.16.0/20", "SWG_DATA_IP=10.0.0.1",
		"192.168.16.0/20,SWG_DATA_IP=10.0.0.1", "192.168.16.0/20=")
	for _, v := range refuse {
		if _, _, err := Validate([]string{envoyAcceptActionName, v}); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	for _, w := range [][]string{{envoyAcceptActionName}, {envoyAcceptActionName, "192.168.16.0/20", "10.0.0.0/8"}} {
		if _, _, err := Validate(w); err == nil {
			t.Errorf("%v accepted", w)
		}
	}
}

func TestEnvoyAcceptRefusedValueRunsNothing(t *testing.T) {
	for _, v := range []string{"192.168.16.1/20", "0.0.0.0/0", "192.168.16.0/20,", "x", "SWG_DATA_IP=10.0.0.1"} {
		f := &fakeRoot{open: true}
		if err := f.root().Run([]string{envoyAcceptActionName, v}, io.Discard); err == nil {
			t.Errorf("%q: accepted", v)
		}
		if len(f.execs) != 0 {
			t.Errorf("%q: ran %v", v, f.execs)
		}
		if strings.Join(f.audit, "|") != "support-cmd-refused:invalid "+envoyAcceptActionName {
			t.Errorf("%q: audit=%v", v, f.audit)
		}
	}
	// No window: refused and recorded, nothing runs.
	f := &fakeRoot{open: false}
	if err := f.root().Run([]string{envoyAcceptActionName, "192.168.16.0/20"}, io.Discard); !errors.Is(err, ErrNoWindow) {
		t.Fatalf("err=%v", err)
	}
	if len(f.execs) != 0 || strings.Join(f.audit, "|") != "support-cmd-refused:no-window "+envoyAcceptActionName+" 192.168.16.0/20" {
		t.Fatalf("execs=%v audit=%v", f.execs, f.audit)
	}
	// No audit line, no run.
	f = &fakeRoot{open: true}
	r := f.root()
	r.Audit = func(string) error { return errors.New("read-only") }
	if err := r.Run([]string{envoyAcceptActionName, "192.168.16.0/20"}, io.Discard); err == nil || len(f.execs) != 0 {
		t.Fatalf("err=%v execs=%v", err, f.execs)
	}
}

func TestEnvoyAcceptSetsTheKeyThenRestartsTheStack(t *testing.T) {
	const list = "192.168.16.0/20,10.5.0.0/16"
	f := &fakeRoot{open: true}
	if err := f.root().Run([]string{envoyAcceptActionName, list}, io.Discard); err != nil {
		t.Fatal(err)
	}
	line := envoyAcceptActionName + " " + list
	if got := strings.Join(f.audit, "|"); got != "support-cmd:"+line+"|support-cmd-ok:"+line {
		t.Fatalf("audit=%v", f.audit)
	}
	want := []string{
		binAmastanPriv + " runtime-set " + envoyAcceptRuntimeKey + "=" + list,
		binSystemctl + " reset-failed amastan-stack.service docker.service",
		binSystemctl + " restart amastan-stack.service",
	}
	if strings.Join(f.execs, "|") != strings.Join(want, "|") {
		t.Fatalf("execs=%v\nwant %v", f.execs, want)
	}

	// "-" clears it (runtime-set with an empty value), then the same restart.
	f = &fakeRoot{open: true}
	if err := f.root().Run([]string{envoyAcceptActionName, "-"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(f.execs) != 3 || f.execs[0] != binAmastanPriv+" runtime-set "+envoyAcceptRuntimeKey+"=" {
		t.Fatalf("execs=%v", f.execs)
	}

	// runtime-set refused on the appliance: the stack is not restarted, the error is on record.
	f = &fakeRoot{open: true}
	r := f.root()
	r.Exec = func(_ context.Context, _ io.Writer, name string, args ...string) error {
		f.execs = append(f.execs, name+" "+strings.Join(args, " "))
		if name == binAmastanPriv {
			return errors.New("exit status 2")
		}
		return nil
	}
	if err := r.Run([]string{envoyAcceptActionName, "192.168.16.0/20"}, io.Discard); err == nil {
		t.Fatal("a failed runtime-set must fail the action")
	}
	if len(f.execs) != 1 || f.audit[len(f.audit)-1] != "support-cmd-error:"+envoyAcceptActionName+" 192.168.16.0/20" {
		t.Fatalf("execs=%v audit=%v", f.execs, f.audit)
	}
}

// Every support action, run with a sample argument, sets no runtime key but this one, and every program it runs
// is one of the fixed binaries.
func TestOnlyTheEnvoyAcceptKeyIsSettableThroughSupport(t *testing.T) {
	fixed := map[string]bool{binAmastan: true, binAmastanPriv: true, binDocker: true, binJournalctl: true,
		binSystemctl: true, binDf: true, binFree: true, binUptime: true, binIP: true, binSS: true}
	runtimeSets := 0
	for _, a := range Actions {
		arg := ""
		switch a.Arg {
		case ArgNone:
		case ArgContainer:
			arg = "amastan-sidecar-a-1"
		case ArgUnit:
			arg = "amastan-stack.service"
		case ArgPlaneCIDR:
			arg = "192.0.2.10/24"
		default:
			arg = "192.168.16.0/20"
		}
		f := &fakeRoot{open: true}
		var calls [][]string
		r := f.root()
		r.Exec = func(_ context.Context, _ io.Writer, name string, args ...string) error {
			calls = append(calls, append([]string{name}, args...))
			return nil
		}
		if err := r.run(context.Background(), a, arg, io.Discard); err != nil {
			t.Fatalf("%s: %v", a.Name, err)
		}
		for _, c := range calls {
			if !fixed[c[0]] {
				t.Errorf("%s runs %s, not a fixed binary", a.Name, c[0])
			}
			if c[0] != binAmastanPriv || len(c) < 2 || c[1] != "runtime-set" {
				continue
			}
			runtimeSets++
			if a.Name != envoyAcceptActionName || len(c) != 3 || !strings.HasPrefix(c[2], envoyAcceptRuntimeKey+"=") {
				t.Errorf("%s sets a runtime key through support: %v", a.Name, c)
			}
		}
	}
	if runtimeSets != 1 {
		t.Fatalf("runtime-set ran %d times across the support actions, want once (%s)", runtimeSets, envoyAcceptActionName)
	}
}
