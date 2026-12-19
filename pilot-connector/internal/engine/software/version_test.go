package software

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

func TestRefuseSelfDowngrade(t *testing.T) {
	prev := RunningVersion
	RunningVersion = func() string { return "1.2.0" }
	t.Cleanup(func() { RunningVersion = prev })

	err := refuseSelfDowngrade(domain.SoftwareBrowser{ID: SelfSoftwareID, Version: "1.1.9"})
	if err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("want downgrade refusal for 1.1.9, got %v", err)
	}
	var r *pin.Refusal
	_ = r

	if err := refuseSelfDowngrade(domain.SoftwareBrowser{ID: SelfSoftwareID, Version: "1.2.0"}); err != nil {
		t.Fatalf("same version must be allowed: %v", err)
	}
	if err := refuseSelfDowngrade(domain.SoftwareBrowser{ID: SelfSoftwareID, Version: "1.3.0"}); err != nil {
		t.Fatalf("upgrade must be allowed: %v", err)
	}
	if err := refuseSelfDowngrade(domain.SoftwareBrowser{ID: "chrome", Version: "0.0.1"}); err != nil {
		t.Fatalf("non-self package must not be gated: %v", err)
	}
}

func TestRefuseSelfDowngradeLabSuffixIsBase(t *testing.T) {
	prev := RunningVersion
	RunningVersion = func() string { return "1.2.0-lab" }
	t.Cleanup(func() { RunningVersion = prev })

	if err := refuseSelfDowngrade(domain.SoftwareBrowser{ID: SelfSoftwareID, Version: "1.2.0"}); err != nil {
		t.Fatalf("1.2.0-lab running must accept package 1.2.0: %v", err)
	}
	if err := refuseSelfDowngrade(domain.SoftwareBrowser{ID: SelfSoftwareID, Version: "1.1.9"}); err == nil {
		t.Fatal("1.2.0-lab running must refuse package 1.1.9")
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.0.0", "1.0.1", -1},
		{"1.2.0", "1.1.9", 1},
		{"1.0.0-lab", "1.0.0", 0},
		{"1.0.0", "1.0.0-lab", 0},
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-rc1", "1.0.0", -1},
	}
	for _, c := range cases {
		got, err := compareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Fatalf("compareVersions(%q,%q)=%d,%v want %d", c.a, c.b, got, err, c.want)
		}
	}
}
