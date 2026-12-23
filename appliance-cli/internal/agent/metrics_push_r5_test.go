package agent

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// W9-2 ruling R5 items 3 and 7 (docs/design/w9-2-metrics-export.md §4.3, §4.6): the folder tree is
// created 0700 and owned by nobody, a symlinked folder is refused, and the data subnet is the
// interface prefix holding SWG_DATA_IP plus its /32 (reported in the reply for the sidecar).

func TestMetricsPushCreatesTheTree0700Nobody(t *testing.T) {
	f := newPushFixture(t)
	if code := f.put(t, testToken, destBody(t, false, "corp-mimir", "https://mimir.example.test/api/v1/push", true)); code != http.StatusOK {
		t.Fatalf("add: %d, want 200", code)
	}
	base := filepath.Join(f.dir, "metrics-push")
	for _, d := range []string{base, filepath.Join(base, "secrets"), secretsDir(f)} {
		st, err := os.Lstat(d)
		if err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
			t.Fatalf("%s: %v %v, want a 0700 directory", d, st, err)
		}
		if got := f.chowns[d]; got != [2]int{65534, 65534} {
			t.Fatalf("%s owner %v, want 65534:65534", d, got)
		}
	}
}

func TestMetricsPushRefusesASymlinkedFolder(t *testing.T) {
	f := newPushFixture(t)
	outside := filepath.Join(f.dir, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(f.dir, "metrics-push")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "secrets")); err != nil {
		t.Fatal(err)
	}
	if code := f.put(t, testToken, destBody(t, true, "corp-mimir", "https://mimir.example.test/api/v1/push", true)); code != http.StatusBadRequest {
		t.Fatalf("symlinked folder: %d, want 400", code)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 || len(f.actions) != 0 {
		t.Fatalf("wrote through the link (%v) or ran %v", entries, f.actions)
	}
}

func TestDataPrefixesAreTheInterfacePrefixAndTheAddress(t *testing.T) {
	_, mgmt, _ := net.ParseCIDR("198.51.100.10/24")
	mgmt.IP = net.ParseIP("198.51.100.10")
	_, data, _ := net.ParseCIDR("192.0.2.79/24")
	data.IP = net.ParseIP("192.0.2.79")
	got := DataPrefixesFrom("192.0.2.79", []net.Addr{mgmt, data})
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.79/32"), netip.MustParsePrefix("192.0.2.0/24")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := DataPrefixesFrom("192.0.2.79", []net.Addr{mgmt}); !reflect.DeepEqual(got, want[:1]) {
		t.Fatalf("no interface holds it: got %v, want the /32 alone", got)
	}
	if got := DataPrefixesFrom("", []net.Addr{data}); len(got) != 0 {
		t.Fatalf("no SWG_DATA_IP: got %v", got)
	}
}

func TestMetricsPushReplyReportsTheDataSubnet(t *testing.T) {
	f := newPushFixture(t)
	req := httptest.NewRequest(http.MethodPut, metricsPushPath, strings.NewReader(destBody(t, false, "corp-mimir", "https://mimir.example.test/api/v1/push", true)))
	req.Header.Set(TokenHeader, testToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	var out struct {
		DataCIDRs []string `json:"data_cidrs"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if !reflect.DeepEqual(out.DataCIDRs, []string{"192.0.2.0/24"}) {
		t.Fatalf("data_cidrs %v, want the fixture's 192.0.2.0/24", out.DataCIDRs)
	}
}
