package datadisk

import (
	"testing"
)

// W4-HW-d r4 P2: empty SysfsType with err==nil must refuse (not treat as whole disk).

func TestValidateRefusesEmptySysfsType(t *testing.T) {
	f := &fakeProbe{rootDisk: "/dev/sda", sizeGiB: map[string]int{"/dev/sdb": DataDiskMinGiB}}
	p := f.hooks()
	p.SysfsType = func(string) (string, error) { return "", nil }
	if _, err := ValidateCandidate("/dev/sdb", p); err == nil {
		t.Fatal("empty SysfsType with err==nil must refuse")
	}
}

// Shared fixture with shell test_w4hwd_data_disk_r4.sh / P3:
// identity preference is WWN, then serial, then by-id path.
// Values mirror the shell behavioural cases (wwn-DEADBEEF001 vs ata-OLD).

func TestPickDeviceIdentitySharedFixture(t *testing.T) {
	cases := []struct {
		name        string
		wwnByID     string
		lsblkWWN    string
		serialByID  string
		lsblkSerial string
		otherByID   string
		want        string
		wantErr     bool
	}{
		{
			name:       "WWN from lsblk preferred over serial-like by-id",
			lsblkWWN:   "DEADBEEF001",
			serialByID: "ata-OLD",
			want:       "wwn-DEADBEEF001",
		},
		{
			name:        "WWN from by-id preferred over lsblk serial",
			wwnByID:     "wwn-FROMBYID",
			lsblkSerial: "SERIALONLY",
			want:        "wwn-FROMBYID",
		},
		{
			name:        "serial from by-id when no WWN",
			serialByID:  "ata-OLD",
			lsblkSerial: "SERIALONLY",
			want:        "ata-OLD",
		},
		{
			name:        "serial from lsblk when no WWN and no serial by-id",
			lsblkSerial: "SERIALONLY",
			otherByID:   "usb-OTHER",
			want:        "serial-SERIALONLY",
		},
		{
			name:      "by-id path last resort",
			otherByID: "usb-OTHER",
			want:      "usb-OTHER",
		},
		{
			name:    "nothing available refuses",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PickDeviceIdentity(tc.wwnByID, tc.lsblkWWN, tc.serialByID, tc.lsblkSerial, tc.otherByID)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}
