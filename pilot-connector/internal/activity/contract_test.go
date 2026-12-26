package activity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-4. The wire contract both sides test against (testdata/contract_v1.json, commit 1a51f93d).
// Every example in it is synthetic.

type contract struct {
	DesiredState struct {
		Fields       []string                        `json:"fields"`
		UserFields   []string                        `json:"user_fields"`
		NoticeFields []string                        `json:"notice_fields"`
		Kinds        []string                        `json:"kinds"`
		Retention    struct{ Default, Min, Max int } `json:"retention_days"`
		Langs        []string                        `json:"langs"`
		Examples     map[string]json.RawMessage      `json:"examples"`
	} `json:"desired_state"`
	Heartbeat struct {
		Fields            []string                   `json:"fields"`
		States            []string                   `json:"activity_state"`
		SessionUserFields []string                   `json:"session_user_fields"`
		SessionUserStates []string                   `json:"session_user_states"`
		SensorFields      []string                   `json:"sensor_fields"`
		Examples          map[string]json.RawMessage `json:"examples"`
	} `json:"heartbeat"`
	Events struct {
		Route         string          `json:"route"`
		BatchFields   []string        `json:"batch_fields"`
		EventFields   []string        `json:"event_fields"`
		ProgramFields []string        `json:"program_fields"`
		FileFields    []string        `json:"file_fields"`
		HashStatus    []string        `json:"hash_status"`
		Signature     []string        `json:"signature"`
		DestClass     []string        `json:"dest_class"`
		Confidence    []string        `json:"user_confidence"`
		Limits        map[string]int  `json:"limits"`
		ExampleBatch  json.RawMessage `json:"example_batch"`
		ExampleAnswer json.RawMessage `json:"example_answer"`
	} `json:"events"`
}

func loadContract(t *testing.T) contract {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "contract_v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c contract
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// jsonFields lists a struct type's JSON names, in declaration order.
func jsonFields(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name != "" && name != "-" {
			out = append(out, name)
		}
	}
	return out
}

func sameSet(t *testing.T, what string, got, want []string) {
	t.Helper()
	g := append([]string(nil), got...)
	w := append([]string(nil), want...)
	sort.Strings(g)
	sort.Strings(w)
	if !reflect.DeepEqual(g, w) {
		t.Errorf("%s: fields %v, the contract says %v", what, g, w)
	}
}

// AG-T17: the wire types carry exactly the contract's fields: no field can be added without a
// reviewed contract change (design §3.4, "No other fields").
func TestWireTypesCarryExactlyTheContractFields(t *testing.T) {
	c := loadContract(t)
	sameSet(t, "event", jsonFields(reflect.TypeOf(domain.ActivityEvent{})), c.Events.EventFields)
	sameSet(t, "program", jsonFields(reflect.TypeOf(domain.ActivityProgram{})), c.Events.ProgramFields)
	sameSet(t, "file", jsonFields(reflect.TypeOf(domain.ActivityFile{})), c.Events.FileFields)
	sameSet(t, "batch", jsonFields(reflect.TypeOf(domain.ActivityBatch{})), c.Events.BatchFields)
	sameSet(t, "sensor", jsonFields(reflect.TypeOf(domain.ActivitySensor{})), c.Heartbeat.SensorFields)
	sameSet(t, "session user", jsonFields(reflect.TypeOf(domain.SessionUser{})), c.Heartbeat.SessionUserFields)

	var hb []string
	for _, f := range jsonFields(reflect.TypeOf(domain.TelemetrySummary{})) {
		if strings.HasPrefix(f, "activity_") || f == "session_users" {
			hb = append(hb, f)
		}
	}
	sameSet(t, "heartbeat activity fields", hb, c.Heartbeat.Fields)

	// The example batch round-trips through the agent's types with no field lost or added.
	var b domain.ActivityBatch
	dec := json.NewDecoder(strings.NewReader(string(c.Events.ExampleBatch)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		t.Fatalf("the contract's example batch does not fit the agent's types: %v", err)
	}
	if len(b.Events) != 2 || b.Events[0].Program == nil || b.Events[1].File == nil {
		t.Fatalf("example batch read as %+v", b)
	}
	var a domain.ActivityAnswer
	dec = json.NewDecoder(strings.NewReader(string(c.Events.ExampleAnswer)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil || a.Accepted != 2 {
		t.Fatalf("example answer: %+v %v", a, err)
	}
	if c.Events.Route != "POST "+EventsPath {
		t.Fatalf("route %q, the agent posts to %q", c.Events.Route, EventsPath)
	}
	if c.Events.Limits["max_events"] != MaxBatchEvents || c.Events.Limits["max_bytes"] != MaxBatchBytes ||
		c.Events.Limits["max_path"] != MaxPath || c.Events.Limits["max_name"] != MaxName {
		t.Fatalf("limits %v differ from the agent's", c.Events.Limits)
	}
	sameSet(t, "states", []string{domain.ActivityOff, domain.ActivityArmed, domain.ActivityNoticePending, domain.ActivityCollecting, domain.ActivityExpired}, c.Heartbeat.States)
	sameSet(t, "session user states", []string{UserNotListed, UserNoticePending, UserCollecting, UserTrayClosed}, c.Heartbeat.SessionUserStates)
	if DefaultAuthExpiry != 24*time.Hour {
		t.Fatalf("expiry %v, the contract says 24 hours", DefaultAuthExpiry)
	}
	sameSet(t, "kinds", []string{KindProgramStart, KindFileUSB, KindFileSync}, c.DesiredState.Kinds)
}

// AG-T01: a missing block, on:false, an unknown v, an unknown kind or an out-of-range retention
// read off. The agent fails towards privacy.
func TestPolicyReadsOffUnlessTheBlockIsWhole(t *testing.T) {
	c := loadContract(t)
	on := ParsePolicy(c.DesiredState.Examples["on"])
	if !on.On || len(on.Users) != 1 || on.RetentionDays != 30 || on.Notice.Version != 3 || on.Notice.Lang != "fr" {
		t.Fatalf("the contract's on example read as %+v", on)
	}
	if !on.Enabled("S-1-5-21-1000000001-1000000002-1000000003-1105") || on.Enabled("S-1-5-21-9-9-9-1001") {
		t.Fatal("Enabled must match the listed SIDs only")
	}
	for name, raw := range map[string]json.RawMessage{
		"missing":   nil,
		"null":      json.RawMessage("null"),
		"not json":  json.RawMessage("{"),
		"empty":     json.RawMessage("{}"),
		"array":     json.RawMessage("[]"),
		"string v":  json.RawMessage(`{"v":"1","on":true}`),
		"no notice": json.RawMessage(`{"v":1,"on":true,"users":[{"sid":"S-1-5-21-1-2-3-1105","account":"A\\b"}],"kinds":["program_start"],"retention_days":30}`),
	} {
		if ParsePolicy(raw).On {
			t.Errorf("%s: read on", name)
		}
	}
	for _, name := range []string{"off_flag", "off_unknown_version", "off_unknown_kind", "off_retention_out_of_range"} {
		if ParsePolicy(c.DesiredState.Examples[name]).On {
			t.Errorf("contract example %s: read on", name)
		}
	}
	if c.DesiredState.Retention.Min != MinRetentionDays || c.DesiredState.Retention.Max != MaxRetentionDays {
		t.Fatalf("retention range %+v differs from the agent's %d-%d", c.DesiredState.Retention, MinRetentionDays, MaxRetentionDays)
	}
}
