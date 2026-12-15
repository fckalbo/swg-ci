package setup

import (
	"os"
	"path/filepath"
	"strings"
)

// HypervisorID is a coarse platform label from DMI (plain words for operators).
// Product copy must not claim any of these is "supported" until W4-HW-c certifies them.
type HypervisorID string

const (
	HypervisorUnknown     HypervisorID = "unknown"
	HypervisorVMware      HypervisorID = "VMware ESXi"
	HypervisorHyperV      HypervisorID = "Microsoft Hyper-V"
	HypervisorNutanixAHV  HypervisorID = "Nutanix AHV"
	HypervisorQEMUProxmox HypervisorID = "QEMU/Proxmox"
	HypervisorBareMetal   HypervisorID = "bare metal"
)

// PreflightIssue is one plain-language platform check result.
type PreflightIssue struct {
	ID      string // uefi, avx, sse4_2, tpm, balloon, hypervisor
	Level   string // ok, warn, block, assert
	Message string
}

// PreflightReport is shown in Setup (and intended for amastan-priv status).
type PreflightReport struct {
	UEFI            bool
	HasAVX          bool
	HasSSE42        bool
	TPMPresent      bool
	MemoryBallooned bool
	Hypervisor      HypervisorID
	Issues          []PreflightIssue
	AIBlocked       bool
	AIBlockMessage  string
}

// preflightRoot is overridden by tests (Rule 9: unexported; only _test helpers set it).
var preflightRoot = ""

// SetPreflightRootForTest points preflight at a fixture tree (tests only).
func SetPreflightRootForTest(root string) { preflightRoot = root }

// ResetPreflightRootForTest restores host paths.
func ResetPreflightRootForTest() { preflightRoot = "" }

func pfPath(parts ...string) string {
	root := preflightRoot
	if root == "" {
		root = string(os.PathSeparator) // host paths: /proc/cpuinfo, /sys/...
	}
	return filepath.Join(append([]string{root}, parts...)...)
}

// noAIUnknownActionDefault matches sidecar/app/config.py SWG_NO_AI_UNKNOWN_ACTION
// when the env is unset. Do not diverge: TestAIOffMessagePinsNOAIUnknownActionDefault pins both.
const noAIUnknownActionDefault = "allow"

// aiBlockMsgNeverRun is the plain reason when Setup apply has no usable preflight snapshot.
const aiBlockMsgNeverRun = "AI checks for unknown websites are off: platform preflight did not run. " +
	"Unknown websites that are not on an allow or block list follow SWG_NO_AI_UNKNOWN_ACTION (default: " +
	noAIUnknownActionDefault + ")."

// aiBlockMsgAVX is the operator text when AVX is missing. Unknown websites then follow
// SWG_NO_AI_UNKNOWN_ACTION (default from config.py) — the same no-AI path as Lite (see
// sidecar/app/classifier_routes.py _no_ai_unknown_verdict / config.SWG_NO_AI_UNKNOWN_ACTION).
const aiBlockMsgAVX = "AI checks for unknown websites are off: this CPU does not expose AVX. " +
	"Unknown websites that are not on an allow or block list follow SWG_NO_AI_UNKNOWN_ACTION (default: " +
	noAIUnknownActionDefault + "). " +
	"Fix: give the VM a CPU type that exposes AVX (Proxmox host, ESXi EVC level …), then re-run Setup."

const aiBlockMsgSSE42 = "AI checks for unknown websites are off: this CPU does not expose SSE4.2. " +
	"Unknown websites that are not on an allow or block list follow SWG_NO_AI_UNKNOWN_ACTION (default: " +
	noAIUnknownActionDefault + "). " +
	"Fix: give the VM a CPU type that exposes SSE4.2 (and AVX), then re-run Setup."

// Deprecated alias kept for older call sites / messages that still mention the constant name.
const aiBlockMsg = aiBlockMsgAVX

// RunPreflight probes UEFI, CPU flags, TPM, balloon modules, and DMI hypervisor id.
func RunPreflight() PreflightReport {
	r := PreflightReport{Hypervisor: HypervisorUnknown}

	if st, err := os.Stat(pfPath("sys", "firmware", "efi")); err == nil && st.IsDir() {
		r.UEFI = true
		r.Issues = append(r.Issues, PreflightIssue{ID: "uefi", Level: "ok", Message: "UEFI firmware is present"})
	} else {
		r.Issues = append(r.Issues, PreflightIssue{
			ID: "uefi", Level: "assert",
			Message: "UEFI firmware was not found (/sys/firmware/efi). The shipped appliance image boots only in UEFI mode.",
		})
	}

	flags := cpuFlags(pfPath("proc", "cpuinfo"))
	r.HasAVX = flags["avx"]
	r.HasSSE42 = flags["sse4_2"]
	if r.HasSSE42 {
		r.Issues = append(r.Issues, PreflightIssue{ID: "sse4_2", Level: "ok", Message: "CPU flag sse4_2 is present"})
	} else {
		r.AIBlocked = true
		r.AIBlockMessage = aiBlockMsgSSE42
		r.Issues = append(r.Issues, PreflightIssue{ID: "sse4_2", Level: "block", Message: aiBlockMsgSSE42})
	}
	if r.HasAVX {
		r.Issues = append(r.Issues, PreflightIssue{ID: "avx", Level: "ok", Message: "CPU flag avx is present"})
	} else {
		r.AIBlocked = true
		// Prefer the AVX wording when both are missing (dispatch / operator fix path).
		r.AIBlockMessage = aiBlockMsgAVX
		r.Issues = append(r.Issues, PreflightIssue{ID: "avx", Level: "block", Message: aiBlockMsgAVX})
	}

	r.TPMPresent = tpmPresent()
	if r.TPMPresent {
		r.Issues = append(r.Issues, PreflightIssue{ID: "tpm", Level: "ok", Message: "TPM device is present"})
	} else {
		r.Issues = append(r.Issues, PreflightIssue{
			ID: "tpm", Level: "warn",
			Message: "No TPM was found. Disk encryption will unlock with a console passphrase on every boot.",
		})
	}

	mods := readFileTrim(pfPath("proc", "modules"))
	r.MemoryBallooned = strings.Contains(mods, "virtio_balloon") || strings.Contains(mods, "hv_balloon")
	if r.MemoryBallooned {
		r.Issues = append(r.Issues, PreflightIssue{
			ID: "balloon", Level: "warn",
			Message: "A memory balloon driver is loaded (virtio_balloon or hv_balloon). MemTotal may read low; reserve memory in the hypervisor and avoid ballooning.",
		})
	} else {
		r.Issues = append(r.Issues, PreflightIssue{ID: "balloon", Level: "ok", Message: "No memory balloon driver is loaded"})
	}

	vendor := readFileTrim(pfPath("sys", "class", "dmi", "id", "sys_vendor"))
	product := readFileTrim(pfPath("sys", "class", "dmi", "id", "product_name"))
	r.Hypervisor = classifyHypervisor(vendor, product)
	r.Issues = append(r.Issues, PreflightIssue{
		ID: "hypervisor", Level: "ok",
		Message: "Hypervisor id: " + string(r.Hypervisor) + " (to be verified in W4-HW-c; not a support claim)",
	})
	return r
}

func cpuFlags(path string) map[string]bool {
	out := map[string]bool{}
	raw := readFileTrim(path)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "flags") {
			continue
		}
		_, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		for _, f := range strings.Fields(rest) {
			out[f] = true
		}
	}
	return out
}

func tpmPresent() bool {
	for _, name := range []string{"tpm0", "tpmrm0"} {
		if _, err := os.Stat(pfPath("dev", name)); err == nil {
			return true
		}
	}
	if preflightRoot == "" {
		for _, p := range []string{"/dev/tpm0", "/dev/tpmrm0"} {
			if _, err := os.Stat(p); err == nil {
				return true
			}
		}
	}
	return false
}

func readFileTrim(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func classifyHypervisor(vendor, product string) HypervisorID {
	v := strings.ToLower(vendor)
	p := strings.ToLower(product)
	switch {
	case strings.Contains(v, "vmware"):
		return HypervisorVMware
	case strings.Contains(v, "microsoft"):
		return HypervisorHyperV
	case strings.Contains(v, "nutanix") || strings.Contains(p, "ahv"):
		return HypervisorNutanixAHV
	case strings.Contains(v, "qemu") || strings.Contains(p, "qemu") || strings.Contains(p, "proxmox"):
		return HypervisorQEMUProxmox
	case v == "" && p == "":
		return HypervisorUnknown
	default:
		return HypervisorBareMetal
	}
}

// OfferAIParts is true when Setup may start Triton / AI modules.
// A zero Preflight (never run) fails closed — never "AI allowed because preflight never ran".
// FullApply always re-runs RunPreflight so apply does not trust a stale draft snapshot.
func OfferAIParts(d Draft) bool {
	if preflightNeverRun(d.Preflight) {
		return false
	}
	if d.Preflight.AIBlocked {
		return false
	}
	return d.Preflight.HasAVX && d.Preflight.HasSSE42
}

func preflightNeverRun(r PreflightReport) bool {
	return !r.AIBlocked && !r.HasAVX && !r.HasSSE42 && r.AIBlockMessage == "" && len(r.Issues) == 0
}

// AIPartsBlockMessage is the plain operator text when AI must not start.
func AIPartsBlockMessage(d Draft) string {
	if OfferAIParts(d) {
		return ""
	}
	if preflightNeverRun(d.Preflight) {
		return aiBlockMsgNeverRun
	}
	if d.Preflight.AIBlockMessage != "" {
		return d.Preflight.AIBlockMessage
	}
	return aiBlockMsg
}

// FormatPreflightPlain returns operator-facing lines for Setup / status surfaces.
func FormatPreflightPlain(r PreflightReport) []string {
	var lines []string
	for _, i := range r.Issues {
		lines = append(lines, strings.ToUpper(i.Level)+": "+i.Message)
	}
	return lines
}
