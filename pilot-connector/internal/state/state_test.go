package state

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveLoadClear(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)

	f := File{DeviceID: "dev-1", DeviceToken: "tok", Server: "http://127.0.0.1:8010"}
	if err := Save(f); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.DeviceID != "dev-1" || loaded.DeviceToken != "tok" {
		t.Fatalf("unexpected load: %+v", loaded)
	}
	info, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("state file should be private: %o", info.Mode().Perm())
	}
	if err := ClearEnrollment(); err != nil {
		t.Fatal(err)
	}
	loaded, _ = Load()
	if loaded.DeviceToken != "" || loaded.DeviceID != "" {
		t.Fatalf("expected cleared enrollment, got %+v", loaded)
	}
	if loaded.Server != "http://127.0.0.1:8010" {
		t.Fatalf("server should remain: %+v", loaded)
	}
	if len(loaded.DeviceTokenEnc) != 0 {
		t.Fatalf("encrypted token should clear: %+v", loaded)
	}
}

func TestSaveCACertPathPreservesDeviceTokenEnc(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)

	enc := []byte{0x01, 0x02, 0x03, 0x04}
	f := File{
		DeviceID:       "dev-1",
		DeviceTokenEnc: enc,
		Server:         "https://192.0.2.9:8443",
	}
	if err := Save(f); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "appliance-ca.crt")
	if err := SaveCACertPath(caPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.DeviceID != "dev-1" {
		t.Fatalf("device_id wiped: %+v", loaded)
	}
	if !bytes.Equal(loaded.DeviceTokenEnc, enc) {
		t.Fatalf("device_token_enc wiped: %+v", loaded)
	}
	if loaded.Server != "https://192.0.2.9:8443" {
		t.Fatalf("server wiped: %+v", loaded)
	}
	if loaded.CACertPath != caPath {
		t.Fatalf("ca_cert_path: %q", loaded.CACertPath)
	}
}

func TestSaveCACertPathPreservesUnknownFields(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)

	raw := []byte(`{"device_id":"dev-1","device_token_enc":"AQIDBA==","applied_version":3,"future_field":"keep"}`)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveCACertPath("/tmp/ca.crt"); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if m["future_field"] != "keep" {
		t.Fatalf("unknown field dropped: %s", out)
	}
	if m["applied_version"] != float64(3) {
		t.Fatalf("applied_version dropped: %s", out)
	}
	if m["device_id"] != "dev-1" {
		t.Fatalf("device_id dropped: %s", out)
	}
	if m["ca_cert_path"] != "/tmp/ca.crt" {
		t.Fatalf("ca_cert_path missing: %s", out)
	}
}

func TestWriteAtomicSurvivesCrashLeftover(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	prev := []byte(`{"device_id":"old"}`)
	if err := WriteAtomic(path, prev, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".state-crash.tmp"), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) {
		t.Fatalf("primary must stay valid JSON, got %s", raw)
	}
	next := []byte(`{"device_id":"new"}`)
	if err := WriteAtomic(path, next, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) {
		t.Fatalf("after write must be valid JSON, got %s", raw)
	}
}

func TestRuntimeStatusHeartbeatSources(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	// The sources below are those of an enrolled PC (a PC with no enrolment: next test).
	if err := Save(File{DeviceID: "dev-1", Server: "http://10.0.0.5:8010"}); err != nil {
		t.Fatal(err)
	}

	hb, src := StatusHeartbeat("", false, RuntimeStatus{})
	if hb != "" || src != "none" {
		t.Fatalf("empty: %q %q", hb, src)
	}

	if err := WriteRuntimeStatus(RuntimeStatus{LastHeartbeat: "2026-10-22T20:10:00Z", BrowserOK: true}); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntimeStatus()
	if err != nil {
		t.Fatal(err)
	}
	hb, src = StatusHeartbeat("", false, loaded)
	if src != "runtime-status" || hb != "2026-10-22T20:10:00Z" {
		t.Fatalf("runtime: %q %q", hb, src)
	}
	hb, src = StatusHeartbeat("2026-10-22T20:12:00Z", true, loaded)
	if src != "pipe" || hb != "2026-10-22T20:12:00Z" {
		t.Fatalf("pipe: %q %q", hb, src)
	}
	hb, src = StatusHeartbeat("", true, loaded)
	if src != "pipe" || hb == "" {
		t.Fatalf("live pipe with empty body should still be pipe: %q %q", hb, src)
	}
}

// W6F-INSTALL-R4 (P3 CLI-STATUS-FAKE-HEARTBEAT): since round 3 the service runs on a PC that is not
// enrolled yet, its pipe answers, and `swg-agent-cli status` printed last_heartbeat=<now> (source
// pipe). With no heartbeat recorded, a PC with no enrolment says so, live pipe or not. A heartbeat
// that was recorded (the pipe's, or runtime-status.json with the service down) is still shown as is:
// cmd/swg-agent-cli status_test.go asks for exactly that with the same inputs (an enrolled File in
// memory, no state.json on disk), so StatusHeartbeat cannot tell those apart. A state.json that
// cannot be read is never taken for "not enrolled".
func TestStatusHeartbeatNotEnrolled(t *testing.T) {
	const want = "not enrolled - no heartbeat yet"
	old := RuntimeStatus{LastHeartbeat: "2026-10-22T20:10:00Z"}
	for _, st := range []struct {
		name  string
		state func(t *testing.T)
	}{
		{"no state.json", func(t *testing.T) {}},
		{"state.json from the install only", func(t *testing.T) {
			if err := Save(File{CACertPath: filepath.Join(Dir(), "ca.crt")}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(st.name, func(t *testing.T) {
			t.Setenv("PILOT_STATE_DIR", t.TempDir())
			st.state(t)
			for _, in := range []struct {
				pipeHB string
				pipeOK bool
				rs     RuntimeStatus
			}{
				{"", true, RuntimeStatus{}},  // service up, waiting for the enrolment
				{"", true, old},              // and an older runtime-status.json
				{"", false, RuntimeStatus{}}, // service down, nothing recorded
			} {
				hb, src := StatusHeartbeat(in.pipeHB, in.pipeOK, in.rs)
				if hb != want || src != "none" {
					t.Fatalf("not enrolled, pipe=%v %q runtime=%q: got %q (source %s), want %q (source none)",
						in.pipeOK, in.pipeHB, in.rs.LastHeartbeat, hb, src, want)
				}
			}
		})
	}
	t.Run("unreadable state.json is not 'not enrolled'", func(t *testing.T) {
		t.Setenv("PILOT_STATE_DIR", t.TempDir())
		if err := os.WriteFile(Path(), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if hb, _ := StatusHeartbeat("", false, RuntimeStatus{}); hb == want {
			t.Fatalf("a state.json that cannot be read reported as %q", hb)
		}
	})
}

// W6F-INSTALL-R5 (P4, runtime.go:75): an enrolled PC whose service answers on its pipe but has sent
// no heartbeat yet (it has just started, or has not reached the appliance) showed time.Now() as
// last_heartbeat (source pipe): a heartbeat that never happened. It says "no heartbeat yet", also
// next to an older runtime-status.json and when state.json cannot be read.
func TestStatusHeartbeatEnrolledPipeNoHeartbeatYet(t *testing.T) {
	const want = "no heartbeat yet"
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	if err := Save(File{DeviceID: "dev-1", Server: "http://10.0.0.5:8010"}); err != nil {
		t.Fatal(err)
	}
	for _, rs := range []RuntimeStatus{{}, {LastHeartbeat: "2026-10-22T20:10:00Z"}} {
		if hb, src := StatusHeartbeat("", true, rs); hb != want || src != "pipe" {
			t.Fatalf("enrolled, pipe up, no heartbeat yet (runtime-status %q): got %q (source %s), want %q (source pipe)",
				rs.LastHeartbeat, hb, src, want)
		}
	}
	if hb, src := StatusHeartbeat("2026-10-22T20:12:00Z", true, RuntimeStatus{}); hb != "2026-10-22T20:12:00Z" || src != "pipe" {
		t.Fatalf("a recorded pipe heartbeat is still shown as is: got %q (%s)", hb, src)
	}
	if err := os.WriteFile(Path(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	hb, _ := StatusHeartbeat("", true, RuntimeStatus{})
	if _, err := time.Parse(time.RFC3339, hb); err == nil {
		t.Fatalf("unreadable state.json, pipe up: last_heartbeat %q is a made-up time", hb)
	}
}
