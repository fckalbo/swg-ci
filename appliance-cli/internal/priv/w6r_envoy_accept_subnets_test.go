package priv

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W6R-ENVOY round 2: on a built appliance the operator accepts an attached network outside the proxy guard's
// deny list with `amastan-priv runtime-set AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS=<list>`, then restarts the
// appliance (round 3). The value is checked before anything is written, with the Envoy entrypoint's
// rules (scripts/runtime/envoy-entrypoint.sh) in their canonical form: comma-separated IPv4 CIDRs, no blanks,
// no empty entry, no leading zero, no host bits, prefix 1-32. An empty value clears it.

const envoyAcceptKeyForTest = "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS"

func runtimeSetEnvoyAccept(v string) error {
	return Parse(VerbRuntimeSet, []string{envoyAcceptKeyForTest + "=" + v})
}

func TestRuntimeSetEnvoyAcceptSubnetsAccepted(t *testing.T) {
	for _, v := range []string{"", "192.168.16.0/20", "10.9.0.0/16,192.168.16.0/20", "1.2.3.4/32", "128.0.0.0/1",
		"255.255.255.255/32"} {
		if err := runtimeSetEnvoyAccept(v); err != nil {
			t.Errorf("runtime-set %s=%q must be allowed: %v", envoyAcceptKeyForTest, v, err)
		}
		if err := ValidateRuntimeValue(envoyAcceptKeyForTest, v); err != nil {
			t.Errorf("ValidateRuntimeValue(%q): %v", v, err)
		}
	}
}

func TestRuntimeSetEnvoyAcceptSubnetsRefused(t *testing.T) {
	cases := []struct{ name, value string }{
		{"newline between entries", "192.168.16.0/20\n10.0.0.0/8"},
		{"trailing newline", "192.168.16.0/20\n"},
		{"space only", " "},
		{"spaces only", "   "},
		{"tab", "\t192.168.16.0/20"},
		{"blank around an entry", "10.9.0.0/16, 192.168.16.0/20"},
		{"prefix 0", "0.0.0.0/0"},
		{"prefix 0 on a network", "192.168.16.0/0"},
		{"prefix 33", "192.168.16.0/33"},
		{"host bits", "192.168.16.1/20"},
		{"host bits in a second entry", "10.0.0.0/8,10.0.0.1/8"},
		{"leading zero in an octet", "192.168.016.0/20"},
		{"leading zero in the prefix", "192.168.16.0/020"},
		{"octet over 255", "256.168.16.0/20"},
		{"no prefix", "192.168.16.0"},
		{"empty prefix", "192.168.16.0/"},
		{"three octets", "192.168.16/20"},
		{"five octets", "192.168.16.0.0/20"},
		{"IPv6", "fd00::/64"},
		{"word", "x"},
		{"negative", "-1.0.0.0/8"},
		{"semicolon", "192.168.16.0/20;10.0.0.0/8"},
		{"space separated", "192.168.16.0/20 10.0.0.0/8"},
		{"empty entry", "192.168.16.0/20,,10.0.0.0/8"},
		{"trailing comma", "192.168.16.0/20,"},
		{"leading comma", ",192.168.16.0/20"},
		{"comma only", ","},
		{"shell", "$(id)"},
	}
	for _, c := range cases {
		if err := runtimeSetEnvoyAccept(c.value); err == nil {
			t.Errorf("%s: runtime-set %s=%q must be refused", c.name, envoyAcceptKeyForTest, c.value)
		}
		// The value check alone refuses it too (Parse's character filter is not the only guard).
		if err := ValidateRuntimeValue(envoyAcceptKeyForTest, c.value); err == nil {
			t.Errorf("%s: ValidateRuntimeValue(%q) must refuse", c.name, c.value)
		}
	}
}

func TestRuntimeSetEnvoyAcceptHostBitsNamesTheNetwork(t *testing.T) {
	err := ValidateRuntimeValue(envoyAcceptKeyForTest, "192.168.16.1/20")
	if err == nil {
		t.Fatal("host bits must be refused")
	}
	for _, want := range []string{envoyAcceptKeyForTest, "192.168.16.1/20", "192.168.16.0/20"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err, want)
		}
	}
}

func TestRuntimeSetEmptyValueStaysRefusedForOtherKeys(t *testing.T) {
	for _, kv := range []string{"FAIL_MODE=", "SWG_DATA_IP=", "PILOT_HTTP_VALVE_DEVICES=", "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETSX="} {
		if Parse(VerbRuntimeSet, []string{kv}) == nil {
			t.Errorf("%s must stay refused", kv)
		}
	}
}

// The table the Envoy entrypoint test reads too (tests/scripts/test_envoy_config_rendering.py,
// test_the_value_table_shared_with_runtime_set): what runtime-set accepts, the entrypoint takes.
type envoyAcceptTable struct {
	BothAccept    []string `json:"both_accept"`
	BothRefuse    []string `json:"both_refuse"`
	GoRefuses     []string `json:"go_refuses_entrypoint_accepts"`
	UnicodeRefuse []string `json:"unicode_refuse"`
	Bounds        struct {
		MaxSubnets int    `json:"max_subnets"`
		MaxLength  int    `json:"max_length"`
		TooMany    string `json:"too_many"`
		TooLong    string `json:"too_long"`
	} `json:"bounds"`
}

func readEnvoyAcceptTable(t *testing.T) envoyAcceptTable {
	t.Helper()
	path := filepath.Join("..", "..", "..", "tests", "scripts", "fixtures", "w6r_envoy_accept_values.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var table envoyAcceptTable
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.BothAccept) == 0 || len(table.BothRefuse) == 0 || len(table.GoRefuses) == 0 ||
		len(table.UnicodeRefuse) == 0 || table.Bounds.MaxSubnets == 0 || table.Bounds.MaxLength == 0 {
		t.Fatalf("empty group in %s", path)
	}
	return table
}

func TestRuntimeSetEnvoyAcceptSharedTable(t *testing.T) {
	table := readEnvoyAcceptTable(t)
	for _, v := range table.BothAccept {
		if err := runtimeSetEnvoyAccept(v); err != nil {
			t.Errorf("both_accept %q refused: %v", v, err)
		}
	}
	var refused []string
	for _, group := range [][]string{table.BothRefuse, table.GoRefuses, table.UnicodeRefuse} {
		refused = append(refused, group...)
	}
	for _, v := range refused {
		if runtimeSetEnvoyAccept(v) == nil {
			t.Errorf("%q must be refused by runtime-set", v)
		}
		// The value check alone refuses it too, not only Parse's character filter (round 5, P4).
		if ValidateRuntimeValue(envoyAcceptKeyForTest, v) == nil {
			t.Errorf("%q must be refused by ValidateRuntimeValue", v)
		}
	}
}

// Round 5 (P3): at most max_subnets subnets and max_length characters, the same bounds as the entrypoint.
func TestRuntimeSetEnvoyAcceptBounds(t *testing.T) {
	b := readEnvoyAcceptTable(t).Bounds
	if n := len(strings.Split(b.TooMany, ",")); n != b.MaxSubnets+1 || len(b.TooMany) > b.MaxLength {
		t.Fatalf("too_many has %d subnets, %d characters", n, len(b.TooMany))
	}
	if len(b.TooLong) <= b.MaxLength {
		t.Fatalf("too_long has %d characters", len(b.TooLong))
	}
	for v, want := range map[string]string{
		b.TooMany: fmt.Sprintf("at most %d subnets", b.MaxSubnets),
		b.TooLong: fmt.Sprintf("at most %d characters", b.MaxLength),
	} {
		err := ValidateRuntimeValue(envoyAcceptKeyForTest, v)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), envoyAcceptKeyForTest) {
			t.Errorf("%d-character value: err=%v, want it to say %q", len(v), err, want)
		}
	}
	// The bound itself is allowed: max_subnets subnets of the longest form.
	var longest []string
	for i := 0; i < b.MaxSubnets; i++ {
		longest = append(longest, fmt.Sprintf("255.255.255.%d/32", 240+i))
	}
	if err := runtimeSetEnvoyAccept(strings.Join(longest, ",")); err != nil {
		t.Fatalf("%d subnets of 18 characters refused: %v", b.MaxSubnets, err)
	}
}
