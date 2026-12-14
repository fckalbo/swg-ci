package status

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseServices(t *testing.T) {
	got, err := ParseServices(
		"sidecar-a\tUp 3 hours (healthy)\n" +
			"envoy-a\tUp 3 hours (unhealthy)\n" +
			"worker\tRestarting (1) 4 seconds ago\n" +
			"keycloak-init\tExited (0) 3 hours ago\n" +
			"redis\tExited (137) 3 hours ago\n",
	)
	if err != nil {
		t.Fatal(err)
	}
	want := ServiceCounts{Total: 5, Running: 1, Unhealthy: 1, Restarting: 1, Stopped: 1, Completed: 1}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestParseServicesRejectsMalformedOutput(t *testing.T) {
	if _, err := ParseServices("not-a-container-status"); err == nil {
		t.Fatal("expected malformed output error")
	}
}

func TestCollectReportsOnlyAllowlistedRuntimeValues(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	reportTime := now.Add(-time.Hour)
	selftestJSON := fmt.Sprintf(
		`{"version":1,"started_at":%q,"duration_ms":100,"layout":"ha","summary":{"pass":4,"warn":1,"fail":0,"skip":0,"secret":99},"checks":[{"id":"ST-09","status":"pass","detail":"sensitive licence detail"}]}`,
		reportTime.Format(time.RFC3339Nano),
	)
	deps := Dependencies{
		Now: func() time.Time { return now },
		LoadRuntimeEnv: func(string) (map[string]string, string) {
			return map[string]string{
				"SWG_LAYOUT":        "standard",
				"SWG_MGMT_IP":       "192.0.2.10",
				"SWG_DATA_IP":       "198.51.100.10",
				"MAIL_ENGINE_TOKEN": "runtime-secret-value",
				"SWG_COMPOSE_CMD":   "must-not-be-emitted",
			}, "/runtime.env"
		},
		Exec: func(name string, args ...string) ([]byte, error) {
			if name != "docker" {
				t.Fatalf("unexpected command %q", name)
			}
			return []byte("sidecar-a\tUp 3 hours (healthy)\nworker\tRestarting (1) 4 seconds ago\n"), nil
		},
		ReadFile: func(path string) ([]byte, error) {
			switch path {
			case "/state/last.json":
				return []byte(selftestJSON), nil
			case "/proc/loadavg":
				return []byte("0.25 0.30 0.40 1/100 10\n"), nil
			case "/proc/meminfo":
				return []byte("MemTotal:       1000 kB\nMemAvailable:     0 kB\n"), nil
			case "/proc/uptime":
				return []byte("123.5 100.0\n"), nil
			default:
				return nil, errors.New("not found")
			}
		},
		Statfs: func(path string) (float64, error) { return 45, nil },
		NumCPU: func() int { return 8 },
	}

	report := Collect("/project", "/state", deps)
	if report.Layout.Status != FieldOK || report.Layout.Value == nil || *report.Layout.Value != "standard" {
		t.Fatalf("layout not collected: %+v", report.Layout)
	}
	if report.Services.Status != FieldOK || report.Services.Value == nil ||
		report.Services.Value.Total != 2 || report.Services.Value.Restarting != 1 {
		t.Fatalf("services not collected: %+v", report.Services)
	}
	if report.SelfTest.Status != FieldOK || report.SelfTest.Value == nil || report.SelfTest.Value.AgeSeconds != 3600 {
		t.Fatalf("self-test not collected correctly: %+v; input=%s", report.SelfTest, selftestJSON)
	}
	if report.Licence.Status != FieldOK || report.Licence.Value == nil ||
		report.Licence.Value.Status != "pass" || !report.Licence.Value.ObservedAt.Equal(reportTime) {
		t.Fatalf("licence observation must be historical: %+v", report.Licence)
	}
	if report.Resources.MemoryAvailableBytes.Value == nil || *report.Resources.MemoryAvailableBytes.Value != 0 {
		t.Fatalf("zero available memory is a valid observation: %+v", report.Resources.MemoryAvailableBytes)
	}

	jsonOutput, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	humanOutput := Human(report)
	for _, secret := range []string{"runtime-secret-value", "must-not-be-emitted", "sensitive licence detail"} {
		if bytes.Contains(jsonOutput, []byte(secret)) || strings.Contains(humanOutput, secret) {
			t.Errorf("output leaked %q", secret)
		}
	}
	if !strings.Contains(humanOutput, "Last licence observation:") {
		t.Fatalf("human output lacks historical licence label: %s", humanOutput)
	}
}

func TestCollectMarksOldSelfTestStale(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	old := now.Add(-25 * time.Hour)
	data := fmt.Sprintf(
		`{"version":1,"started_at":%q,"summary":{"pass":1},"checks":[{"id":"ST-09","status":"warn"}]}`,
		old.Format(time.RFC3339Nano),
	)
	selftestField, licenceField := collectSelfTest("/last.json", now, func(string) ([]byte, error) {
		return []byte(data), nil
	})
	if selftestField.Status != FieldStale || selftestField.Value == nil {
		t.Fatalf("expected stale self-test with value, got %+v", selftestField)
	}
	if licenceField.Status != FieldStale || licenceField.Value == nil {
		t.Fatalf("expected stale historical licence observation, got %+v", licenceField)
	}
}

func TestCollectSelfTestMissingAndInvalid(t *testing.T) {
	now := time.Now()
	missing, missingLicence := collectSelfTest("/missing", now, func(string) ([]byte, error) {
		return nil, errors.New("not found")
	})
	if missing.Status != FieldUnavailable || missing.Value != nil || missingLicence.Status != FieldUnavailable {
		t.Fatalf("missing report must be unavailable: %+v %+v", missing, missingLicence)
	}
	invalid, _ := collectSelfTest("/invalid", now, func(string) ([]byte, error) {
		return []byte(`{"version":1,"started_at":"invalid"}`), nil
	})
	if invalid.Status != FieldUnavailable {
		t.Fatalf("invalid report must be unavailable: %+v", invalid)
	}
}

func TestCollectMissingConfigAndDockerErrorAreUnavailable(t *testing.T) {
	report := Collect("/project", "/state", Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) { return nil, "" },
		Exec: func(string, ...string) ([]byte, error) {
			return nil, errors.New("docker permission denied")
		},
		ReadFile: func(string) ([]byte, error) { return nil, errors.New("not found") },
		Statfs:   func(string) (float64, error) { return 0, errors.New("not found") },
		NumCPU:   func() int { return 2 },
		Now:      time.Now,
	})
	for name, status := range map[string]string{
		"layout": report.Layout.Status, "management": report.ManagementIP.Status,
		"data": report.DataIP.Status, "services": report.Services.Status,
		"selftest": report.SelfTest.Status,
	} {
		if status != FieldUnavailable {
			t.Errorf("%s status = %q, want unavailable", name, status)
		}
	}
}

func TestCollectRejectsInvalidRuntimeValues(t *testing.T) {
	report := Collect("/project", "/state", Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) {
			return map[string]string{
				"SWG_LAYOUT":  "mystery",
				"SWG_MGMT_IP": "not-an-ip",
				"SWG_DATA_IP": "198.51.100.2",
			}, "/runtime.env"
		},
		ReadFile: func(string) ([]byte, error) { return nil, errors.New("not found") },
		Exec:     func(string, ...string) ([]byte, error) { return nil, errors.New("not found") },
		Statfs:   func(string) (float64, error) { return 0, errors.New("not found") },
		NumCPU:   func() int { return 1 },
		Now:      time.Now,
	})
	if report.Layout.Status != FieldUnavailable || report.ManagementIP.Status != FieldUnavailable {
		t.Fatalf("invalid config must be unavailable: %+v %+v", report.Layout, report.ManagementIP)
	}
	if report.DataIP.Status != FieldOK {
		t.Fatalf("valid data IP should remain available: %+v", report.DataIP)
	}
}

func TestInvalidResourceValuesAreUnavailable(t *testing.T) {
	resources := collectResources(Dependencies{
		ReadFile: func(path string) ([]byte, error) {
			switch path {
			case "/proc/loadavg":
				return []byte("NaN 0 0 1/1 1"), nil
			case "/proc/meminfo":
				return []byte("MemTotal: broken\nMemAvailable: 0 kB\n"), nil
			case "/proc/uptime":
				return []byte("Inf 0"), nil
			default:
				return nil, errors.New("not found")
			}
		},
		Statfs: func(string) (float64, error) { return 101, nil },
		NumCPU: func() int { return 1 },
	})
	for name, fieldStatus := range map[string]string{
		"load": resources.Load1.Status, "memory total": resources.MemoryTotalBytes.Status,
		"uptime": resources.UptimeSeconds.Status, "disk": resources.RootDiskUsedPercent.Status,
	} {
		if fieldStatus != FieldUnavailable {
			t.Errorf("%s status = %q, want unavailable", name, fieldStatus)
		}
	}
}

func TestJSONSchemaKeys(t *testing.T) {
	report := Report{
		SchemaVersion: 1,
		GeneratedAt:   time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC),
		Layout:        unavailable[string]("missing"),
		ManagementIP:  unavailable[string]("missing"),
		DataIP:        unavailable[string]("missing"),
		Version:       unavailable[string]("missing"),
		Services:      unavailable[ServiceCounts]("missing"),
		SelfTest:      unavailable[SelfTestSummary]("missing"),
		Licence:       unavailable[LicenceObservation]("missing"),
		Resources: Resources{
			CPUCount: available(1), Load1: unavailable[float64]("missing"),
			MemoryTotalBytes: unavailable[uint64]("missing"), MemoryAvailableBytes: unavailable[uint64]("missing"),
			RootDiskUsedPercent: unavailable[float64]("missing"), UptimeSeconds: unavailable[float64]("missing"),
		},
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	wantKeys := []string{"schema_version", "generated_at", "layout", "management_ip", "data_ip", "version", "services", "last_selftest", "last_licence_observation", "resources"}
	if len(decoded) != len(wantKeys) {
		t.Fatalf("top-level keys = %v", decoded)
	}
	for _, key := range wantKeys {
		if _, ok := decoded[key]; !ok {
			t.Errorf("missing top-level key %q", key)
		}
	}
	var field map[string]json.RawMessage
	if err := json.Unmarshal(decoded["layout"], &field); err != nil {
		t.Fatal(err)
	}
	if len(field) != 3 || field["value"] == nil || field["status"] == nil || field["reason"] == nil {
		t.Errorf("field shape changed: %s", decoded["layout"])
	}
}

func TestRunStatusExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := Run([]string{"--unknown"}, &out, &errOut); code != 2 {
		t.Fatalf("unknown flag exit = %d, want 2", code)
	}
	if code := Run([]string{"unexpected"}, &out, &errOut); code != 2 {
		t.Fatalf("unexpected arg exit = %d, want 2", code)
	}
	if code := Run([]string{"--json", "--root", "/definitely/missing", "--state-dir", "/definitely/missing"}, &out, &errOut); code != 0 {
		t.Fatalf("degraded report exit = %d, want 0", code)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestRunReturnsThreeWhenReportCannotBeWritten(t *testing.T) {
	if code := Run([]string{"--json", "--root", "/missing", "--state-dir", "/missing"}, failingWriter{}, &bytes.Buffer{}); code != 3 {
		t.Fatalf("write failure exit = %d, want 3", code)
	}
}
