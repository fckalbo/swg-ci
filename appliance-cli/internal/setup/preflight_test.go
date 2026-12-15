package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePreflightFixture(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPreflightCPUFlagsAVXRequired(t *testing.T) {
	root := t.TempDir()
	writePreflightFixture(t, root, map[string]string{
		"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: fpu sse sse2 sse4_2\n",
		"proc/modules":                  "ext4 1 0\n",
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC\n",
	})
	// UEFI present
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	r := RunPreflight()
	if r.HasAVX {
		t.Fatal("fixture without avx must report HasAVX=false")
	}
	if !r.AIBlocked {
		t.Fatal("missing AVX must block AI parts")
	}
	if !strings.Contains(strings.ToLower(r.AIBlockMessage), "avx") {
		t.Fatalf("honest AVX message required, got %q", r.AIBlockMessage)
	}
}

func TestPreflightCPUFlagsWithAVX(t *testing.T) {
	root := t.TempDir()
	writePreflightFixture(t, root, map[string]string{
		"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: fpu sse4_2 avx avx2\n",
		"proc/modules":                  "ext4 1 0\n",
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	r := RunPreflight()
	if !r.HasAVX || !r.HasSSE42 {
		t.Fatalf("want AVX+SSE4.2: %+v", r)
	}
	if r.AIBlocked {
		t.Fatal("AVX present must not block AI")
	}
}

func TestPreflightHypervisorIDs(t *testing.T) {
	cases := []struct {
		vendor, product string
		want            HypervisorID
	}{
		{"VMware, Inc.", "VMware Virtual Platform", HypervisorVMware},
		{"Microsoft Corporation", "Virtual Machine", HypervisorHyperV},
		{"Nutanix", "AHV", HypervisorNutanixAHV},
		{"QEMU", "Standard PC (Q35 + ICH9, 2009)", HypervisorQEMUProxmox},
		{"Dell Inc.", "PowerEdge R740", HypervisorBareMetal},
	}
	for _, tc := range cases {
		t.Run(string(tc.want), func(t *testing.T) {
			root := t.TempDir()
			writePreflightFixture(t, root, map[string]string{
				"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: sse4_2 avx\n",
				"proc/modules":                  "ext4 1 0\n",
				"sys/class/dmi/id/sys_vendor":   tc.vendor + "\n",
				"sys/class/dmi/id/product_name": tc.product + "\n",
			})
			if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
				t.Fatal(err)
			}
			SetPreflightRootForTest(root)
			t.Cleanup(ResetPreflightRootForTest)
			r := RunPreflight()
			if r.Hypervisor != tc.want {
				t.Fatalf("got %q want %q", r.Hypervisor, tc.want)
			}
		})
	}
}

func TestPreflightBalloonWarn(t *testing.T) {
	root := t.TempDir()
	writePreflightFixture(t, root, map[string]string{
		"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: sse4_2 avx\n",
		"proc/modules":                  "virtio_balloon 16384 0 - Live 0x0\next4 1 0\n",
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)
	r := RunPreflight()
	if !r.MemoryBallooned {
		t.Fatal("virtio_balloon must set MemoryBallooned")
	}
	found := false
	for _, i := range r.Issues {
		if i.Level == "warn" && strings.Contains(strings.ToLower(i.Message), "balloon") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected balloon warn in issues: %+v", r.Issues)
	}
}

func TestPreflightTPMPresentAbsent(t *testing.T) {
	root := t.TempDir()
	writePreflightFixture(t, root, map[string]string{
		"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: sse4_2 avx\n",
		"proc/modules":                  "ext4 1 0\n",
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	r := RunPreflight()
	if r.TPMPresent {
		t.Fatal("no TPM device → TPMPresent false")
	}
	found := false
	for _, i := range r.Issues {
		if i.Level == "warn" && strings.Contains(strings.ToLower(i.Message), "passphrase") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no TPM must warn about console passphrase: %+v", r.Issues)
	}

	// TPM present
	if err := os.MkdirAll(filepath.Join(root, "dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "dev/tpm0"), []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	r = RunPreflight()
	if !r.TPMPresent {
		t.Fatal("dev/tpm0 must set TPMPresent")
	}
}

func TestPreflightUEFIAssert(t *testing.T) {
	root := t.TempDir()
	writePreflightFixture(t, root, map[string]string{
		"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: sse4_2 avx\n",
		"proc/modules":                  "ext4 1 0\n",
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC\n",
	})
	// No sys/firmware/efi
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)
	r := RunPreflight()
	if r.UEFI {
		t.Fatal("missing efi dir → UEFI false")
	}
	found := false
	for _, i := range r.Issues {
		if i.ID == "uefi" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing UEFI must be asserted in issues: %+v", r.Issues)
	}
}
