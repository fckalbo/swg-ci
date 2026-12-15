package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWizardMissingAVXShowsMessageAndDoesNotOfferAI(t *testing.T) {
	root := t.TempDir()
	writePreflightFixture(t, root, map[string]string{
		"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: sse sse2 sse4_2\n",
		"proc/modules":                  "ext4 1 0\n",
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	pf := RunPreflight()
	d := GoldenDraft(GoldenHardware())
	d.Preflight = pf
	d.Pack = PackCommunityStandard

	if OfferAIParts(d) {
		t.Fatal("missing-AVX box must not offer to start the AI parts")
	}
	msg := AIPartsBlockMessage(d)
	if !strings.Contains(strings.ToLower(msg), "avx") {
		t.Fatalf("plain AVX message required, got %q", msg)
	}
	// Pack step surfaces the block as a visible issue (warn/error), not silent.
	found := false
	for _, i := range ValidateStep(StepPack, d) {
		if strings.Contains(strings.ToLower(i.Message), "avx") {
			found = true
		}
	}
	for _, i := range ValidateStep(StepWelcome, d) {
		if strings.Contains(strings.ToLower(i.Message), "avx") {
			found = true
		}
	}
	if !found {
		t.Fatalf("Setup must show the AVX message on Welcome or Pack: pack=%+v welcome=%+v",
			ValidateStep(StepPack, d), ValidateStep(StepWelcome, d))
	}
}

func TestWizardWithAVXMayOfferAI(t *testing.T) {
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

	d := GoldenDraft(GoldenHardware())
	d.Preflight = RunPreflight()
	d.Pack = PackCommunityStandard
	if !OfferAIParts(d) {
		t.Fatal("AVX present should allow offering AI parts")
	}
}
