package breakglass

import (
	"testing"
	"time"
)

// Backend audit 2026-11 (BE-C08): FAT USB sticks often carry upper-case names.
func TestSigPathForBundleCase(t *testing.T) {
	if got := SigPathForBundle("/media/usb/case42.json"); got != "/media/usb/case42.sig" {
		t.Fatalf("lower-case: %q", got)
	}
	if got := SigPathForBundle("/media/usb/CASE42.JSON"); got == "/media/usb/CASE42.sig" {
		t.Fatalf("BE-C08 looks fixed: assert the paired .sig path instead")
	} else {
		t.Logf("BE-C08 known bug: CASE42.JSON pairs with %q, not CASE42.sig", got)
	}
}

// Clock skew on a box without NTP: boundaries of the install-time window check.
func TestValidateWindowForNowBoundaries(t *testing.T) {
	nb := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	mk := func(start time.Time, d time.Duration) *Bundle {
		return &Bundle{NotBefore: start.Format(time.RFC3339), NotAfter: start.Add(d).Format(time.RFC3339)}
	}
	b := mk(nb, 4*time.Hour)
	cases := []struct {
		name string
		now  time.Time
		want error
	}{
		{"exactly not_after", nb.Add(4 * time.Hour), nil},
		{"one second after not_after", nb.Add(4*time.Hour + time.Second), RefuseExpired},
		{"clock 5m behind (skew allowed)", nb.Add(-5 * time.Minute), nil},
		{"clock 5m1s behind", nb.Add(-5*time.Minute - time.Second), RefuseNotYetValid},
	}
	for _, c := range cases {
		if got := ValidateWindowForNow(b, c.now); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	if err := ValidateWindowForNow(mk(nb, 72*time.Hour), nb); err != nil {
		t.Errorf("72h window refused: %v", err)
	}
	if err := ValidateWindowForNow(mk(nb, 72*time.Hour+time.Second), nb); err != RefuseWindowTooLong {
		t.Errorf("72h+1s window: %v", err)
	}
	// A +01:00 offset names the same instant as Z.
	off := &Bundle{NotBefore: "2026-11-26T11:00:00+01:00", NotAfter: "2026-11-26T15:00:00+01:00"}
	if err := ValidateWindowForNow(off, nb.Add(time.Hour)); err != nil {
		t.Errorf("offset window: %v", err)
	}
}
