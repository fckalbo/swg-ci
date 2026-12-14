package state

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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
