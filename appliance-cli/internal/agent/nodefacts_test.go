package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// finalizedState is an enrolment record RequireEnrolmentFinalized accepts on a real host.
func finalizedState(t *testing.T) diskencrypt.State {
	t.Helper()
	st := diskencrypt.State{
		Version: diskencrypt.StateVersion, TPM: "present", UnlockMethod: "tpm",
		Steps: map[string]diskencrypt.StepRecord{}, Keyslots: map[string]string{},
		BootstrapRemoved: true, SetupDone: true,
		Reencrypt: diskencrypt.ReencryptState{
			Started: true, Completed: true,
			VolumeKeySHA256Before: "aaaa", VolumeKeySHA256After: "bbbb",
		},
	}
	for _, s := range diskencrypt.StepOrder {
		st.Steps[s] = diskencrypt.StepRecord{CompletedAt: testNow}
	}
	return st
}

func writeState(t *testing.T, root string, st diskencrypt.State) {
	t.Helper()
	if err := diskencrypt.SaveState(root, st); err != nil {
		t.Fatal(err)
	}
}

func encrypted() (string, error)   { return "/dev/vda3", nil }
func plainRoot() (string, error)   { return "", diskencrypt.ErrRootNotEncrypted }
func brokenProbe() (string, error) { return "", errors.New("findmnt root SOURCE: exit status 1") }

func TestNodeFactsRouteSchemaAndAuth(t *testing.T) {
	f := newFixture(t, "")
	// No collector: the sidecar maps the error to "not known" (fail closed, never a guess).
	if code, out := f.do(t, http.MethodGet, "/v1/node-facts", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("no collector: %d %v", code, out)
	}
	root := t.TempDir()
	writeState(t, root, finalizedState(t))
	manifest := filepath.Join(root, "manifest.json")
	if err := os.WriteFile(manifest, []byte(`{"images":[{"image":"amastan/sidecar:r1"},{"image":"redis:7"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	release := filepath.Join(root, "release.env")
	if err := os.WriteFile(release, []byte("AMASTAN_PRODUCT_IMAGE_TAG=r1.1.0-rc1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &HostNodeFacts{
		DiskRoot:       root,
		RootDevice:     encrypted,
		Timedatectl:    func() ([]byte, error) { return []byte("yes\nyes\n"), nil },
		ManifestPath:   manifest,
		ImagePresent:   func(ref string) (bool, error) { return ref == "redis:7", nil },
		ReleaseEnvPath: release,
	}
	f.srv.cfg.NodeFacts = h.Collect

	code, out := f.do(t, http.MethodGet, "/v1/node-facts", "")
	if code != http.StatusOK {
		t.Fatalf("node facts: %d %v", code, out)
	}
	// Exactly the keys sidecar/app/metrics_api.py collect_node_facts / collect_stack_readiness read.
	keys := func(m map[string]any) []string {
		var k []string
		for key := range m {
			k = append(k, key)
		}
		sort.Strings(k)
		return k
	}
	if got := keys(out); !reflect.DeepEqual(got, []string{"clock_sync", "disk_encryption", "images", "product_version_file"}) {
		t.Fatalf("top-level keys: %v", got)
	}
	enc := out["disk_encryption"].(map[string]any)
	if !reflect.DeepEqual(keys(enc), []string{"detail", "state"}) || enc["state"] != "on" || enc["detail"] != "tpm" {
		t.Fatalf("disk_encryption: %v", enc)
	}
	clock := out["clock_sync"].(map[string]any)
	if !reflect.DeepEqual(keys(clock), []string{"source", "state", "synchronised"}) ||
		clock["synchronised"] != true || clock["source"] != "NTP" || clock["state"] != "known" {
		t.Fatalf("clock_sync: %v", clock)
	}
	img := out["images"].(map[string]any)
	if !reflect.DeepEqual(keys(img), []string{"images_loaded", "images_total", "state"}) ||
		img["images_loaded"] != float64(1) || img["images_total"] != float64(2) || img["state"] != "known" {
		t.Fatalf("images: %v", img)
	}
	if out["product_version_file"] != "r1.1.0-rc1" {
		t.Fatalf("product_version_file: %v", out["product_version_file"])
	}

	// Same token gate as every other agent route.
	for _, tok := range []string{"", "wrong-token-wrong-token-wrong-token"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/node-facts", nil)
		if tok != "" {
			req.Header.Set(TokenHeader, tok)
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d", tok, rec.Code)
		}
	}
	// Read-only: no write method is routed.
	if code, _ := f.do(t, http.MethodPost, "/v1/node-facts", "{}"); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", code)
	}
}

func TestNodeFactsAllUnknownWhenNothingReadable(t *testing.T) {
	dir := t.TempDir()
	h := &HostNodeFacts{
		DiskRoot:       dir,
		RootDevice:     brokenProbe,
		Timedatectl:    func() ([]byte, error) { return nil, errors.New("timedatectl: exit status 1") },
		ManifestPath:   filepath.Join(dir, "missing.json"),
		ImagePresent:   func(string) (bool, error) { return true, nil },
		ReleaseEnvPath: filepath.Join(dir, "missing.env"),
	}
	raw, err := json.Marshal(h.Collect())
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if out["disk_encryption"].(map[string]any)["state"] != "not_known" {
		t.Fatalf("encryption: %v", out["disk_encryption"])
	}
	c := out["clock_sync"].(map[string]any)
	if c["state"] != "not_known" || c["synchronised"] != nil || c["source"] != nil {
		t.Fatalf("clock: %v", c)
	}
	i := out["images"].(map[string]any)
	if i["state"] != "not_known" || i["images_loaded"] != nil || i["images_total"] != nil {
		t.Fatalf("images: %v", i)
	}
	if out["product_version_file"] != nil {
		t.Fatalf("version: %v", out["product_version_file"])
	}
	// Nil probes are not known too, never a default.
	empty := (&HostNodeFacts{ManifestPath: filepath.Join(dir, "x"), ReleaseEnvPath: filepath.Join(dir, "y")}).Collect()
	if empty.DiskEncryption.State != FactNotKnown || empty.ClockSync.State != FactNotKnown || empty.Images.State != FactNotKnown {
		t.Fatalf("nil probes: %+v", empty)
	}
}

func TestDiskEncryptionFact(t *testing.T) {
	finalized := finalizedState(t)
	pending := finalizedState(t)
	delete(pending.Steps, diskencrypt.StepFinalize)
	pending.SetupDone = false
	noTPM := finalizedState(t)
	noTPM.TPM, noTPM.UnlockMethod = "absent", ""

	cases := []struct {
		name       string
		probe      func() (string, error)
		state      *diskencrypt.State
		corrupt    bool
		wantState  string
		wantDetail string
	}{
		{"finalized tpm", encrypted, &finalized, false, "on", "tpm"},
		{"finalized manual passphrase", encrypted, &noTPM, false, "on", "manual-passphrase"},
		// Encrypted with the image's factory key slot still possibly valid: not "on".
		{"enrolment pending", encrypted, &pending, false, "off", "enrolment not finalized: factory key may still open the disk"},
		{"no record on an encrypted root", encrypted, nil, false, "off", "enrolment not finalized: factory key may still open the disk"},
		{"record unreadable", encrypted, nil, true, "not_known", "enrolment record unreadable"},
		{"plain root", plainRoot, &finalized, false, "off", "root filesystem is not encrypted"},
		// A failed probe is never "off" and never "on", even with a finalized record.
		{"probe failed", brokenProbe, &finalized, false, "not_known", "encryption probe failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.state != nil {
				writeState(t, root, *tc.state)
			}
			if tc.corrupt {
				p := diskencrypt.StatePath(root)
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := ReadDiskEncryption(root, tc.probe)
			if got.State != tc.wantState || got.Detail == nil || *got.Detail != tc.wantDetail {
				d := "<nil>"
				if got.Detail != nil {
					d = *got.Detail
				}
				t.Fatalf("got %s/%q, want %s/%q", got.State, d, tc.wantState, tc.wantDetail)
			}
		})
	}
	if got := ReadDiskEncryption(t.TempDir(), nil); got.State != FactNotKnown {
		t.Fatalf("nil probe: %+v", got)
	}
}

func TestParseClockSync(t *testing.T) {
	cases := []struct {
		out    string
		err    error
		state  string
		synced any
		source any
	}{
		{"yes\nyes\n", nil, "known", true, "NTP"},
		{"no\nyes\n", nil, "known", false, "NTP"},
		{"yes\nno\n", nil, "known", true, "local"},
		{"no\nno\n", nil, "known", false, nil},
		{"yes\n", nil, "not_known", nil, nil},
		{"maybe\nyes\n", nil, "not_known", nil, nil},
		{"", nil, "not_known", nil, nil},
		{"yes\nyes\n", errors.New("exit status 1"), "not_known", nil, nil},
	}
	for _, tc := range cases {
		got := ParseClockSync([]byte(tc.out), tc.err)
		raw, _ := json.Marshal(got)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		if m["state"] != tc.state || m["synchronised"] != tc.synced || m["source"] != tc.source {
			t.Fatalf("%q/%v: %v", tc.out, tc.err, m)
		}
	}
}

func TestReadImagesLoaded(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "m.json")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	three := write(`{"images":[{"image":"a:1"},{"image":"b:1"},{"image":"c:1"}]}`)
	got := ReadImagesLoaded(three, func(ref string) (bool, error) { return ref != "b:1", nil })
	if got.State != FactKnown || *got.ImagesLoaded != 2 || *got.ImagesTotal != 3 {
		t.Fatalf("2 of 3: %+v", got)
	}
	// Docker cannot be asked: not known, never "0 of 3".
	got = ReadImagesLoaded(three, func(string) (bool, error) { return false, errors.New("daemon down") })
	if got.State != FactNotKnown || got.ImagesLoaded != nil || got.ImagesTotal != nil {
		t.Fatalf("docker down: %+v", got)
	}
	for _, body := range []string{`{"images":[]}`, `{"images":[{"image":""}]}`, `not json`, `{"images":"x"}`} {
		if got := ReadImagesLoaded(write(body), func(string) (bool, error) { return true, nil }); got.State != FactNotKnown {
			t.Fatalf("%s: %+v", body, got)
		}
	}
	if got := ReadImagesLoaded(filepath.Join(dir, "absent.json"), func(string) (bool, error) { return true, nil }); got.State != FactNotKnown {
		t.Fatalf("no manifest: %+v", got)
	}
}

func TestReadProductVersion(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "release.env")
	for body, want := range map[string]string{
		"# release\nAMASTAN_RELEASE_VERSION=1.1.0\nAMASTAN_PRODUCT_IMAGE_TAG='r1.1.0'\n": "r1.1.0",
		"AMASTAN_PRODUCT_IMAGE_TAG=\n": "",
		"OTHER=1\n":                    "",
	} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		got := ReadProductVersion(p)
		if (want == "" && got != nil) || (want != "" && (got == nil || *got != want)) {
			t.Fatalf("%q: %v", body, got)
		}
	}
	if ReadProductVersion(filepath.Join(dir, "absent")) != nil {
		t.Fatal("absent file must be nil")
	}
}

func TestHostNodeFactsCachesForMaxAge(t *testing.T) {
	now := testNow
	calls := 0
	h := &HostNodeFacts{
		DiskRoot:    t.TempDir(),
		RootDevice:  func() (string, error) { calls++; return "", diskencrypt.ErrRootNotEncrypted },
		MaxAge:      30 * time.Second,
		Now:         func() time.Time { return now },
		Timedatectl: func() ([]byte, error) { return []byte("yes\nyes\n"), nil },
	}
	h.Collect()
	h.Collect()
	if calls != 1 {
		t.Fatalf("cached read probed %d times", calls)
	}
	now = now.Add(31 * time.Second)
	h.Collect()
	if calls != 2 {
		t.Fatalf("stale cache not refreshed: %d", calls)
	}
}
