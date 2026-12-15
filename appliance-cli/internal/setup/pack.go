package setup

import "fmt"

// PackID is the commercial pack (answers.pack).
type PackID string

const (
	PackCommunityLite     PackID = "community-lite"
	PackCommunityStandard PackID = "community-standard"
	PackBusiness50        PackID = "business-50"
	PackBusiness100       PackID = "business-100"
	PackCompany300        PackID = "company-300"
	PackCompany500        PackID = "company-500"
	PackCompany1000       PackID = "company-1000"
)

// Fit is hardware suitability for a pack on this server.
type Fit int

const (
	FitOK Fit = iota
	FitWarn
	FitFail
	FitDot // sized with us — no automatic verdict
)

// Layout is the compose size tier suggested with a pack.
type Layout string

const (
	LayoutLite     Layout = "lite"
	LayoutStandard Layout = "standard"
	LayoutHA       Layout = "ha"
)

// GlobalMinDiskGiB is the founder floor for every pack (W4-HW-d, 2026-12-10).
// Pack sheet minima below this are raised by EffectiveMinDiskGiB.
const GlobalMinDiskGiB = 150

// PackDef describes one selectable pack in the wizard.
type PackDef struct {
	ID            PackID
	SeatsLabel    string // e.g. "25", "1000+"
	NeedsLabel    string // i18n-assembled in render; raw needs string for tests
	MinCPU        int
	MinRAMGiB     int
	MinDiskGiB    int
	DefaultLayout Layout
	Community     bool
	SizedWithUs   bool
}

// EffectiveMinDiskGiB is max(pack sheet min, global floor). Sized-with-us packs
// still honor the global floor so Setup never installs below 150 GB.
func EffectiveMinDiskGiB(p PackDef) int {
	if p.SizedWithUs {
		return GlobalMinDiskGiB
	}
	if p.MinDiskGiB < GlobalMinDiskGiB {
		return GlobalMinDiskGiB
	}
	return p.MinDiskGiB
}

// DiskFloorRefusalMessage is the plain-words Setup refusal when the disk is too small.
func DiskFloorRefusalMessage(pack PackID, haveGiB int) string {
	need := GlobalMinDiskGiB
	if p, ok := PackByID(pack); ok {
		need = EffectiveMinDiskGiB(p)
	}
	return fmt.Sprintf(
		"This disk is %d GB; Amastan needs at least %d GB. Shut down, grow the disk to %d GB in your hypervisor, start again.",
		haveGiB, need, need,
	)
}

// Packs returns the seven packs in display order (doc 24 §D3).
func Packs() []PackDef {
	return []PackDef{
		{PackCommunityLite, "25", "4 CPU · 12 GB", 4, 12, 80, LayoutLite, true, false},
		{PackCommunityStandard, "25", "6 CPU · 16 GB", 6, 16, 120, LayoutLite, true, false},
		{PackBusiness50, "50", "6 CPU · 16 GB", 6, 16, 120, LayoutLite, false, false},
		{PackBusiness100, "100", "8 CPU · 32 GB", 8, 32, 160, LayoutStandard, false, false},
		{PackCompany300, "300", "12 CPU · 48 GB", 12, 48, 300, LayoutHA, false, false},
		{PackCompany500, "500", "16 CPU · 64 GB", 16, 64, 400, LayoutHA, false, false},
		{PackCompany1000, "1000+", "sized with us", 0, 0, 0, LayoutHA, false, true},
	}
}

// PackByID finds a pack definition.
func PackByID(id PackID) (PackDef, bool) {
	for _, p := range Packs() {
		if p.ID == id {
			return p, true
		}
	}
	return PackDef{}, false
}

// AssessFit compares hardware to pack minimums (records choice only; does not block selection).
func AssessFit(hw Hardware, p PackDef) Fit {
	if p.SizedWithUs {
		// Still refuse below the global disk floor.
		if hw.DiskKnown && hw.DiskGiB < GlobalMinDiskGiB {
			return FitFail
		}
		return FitDot
	}
	cpuOK := hw.CPUCores >= p.MinCPU
	ramOK := hw.RAMGiB >= p.MinRAMGiB
	minDisk := EffectiveMinDiskGiB(p)
	diskOK := !hw.DiskKnown || hw.DiskGiB >= minDisk
	if !cpuOK {
		return FitFail
	}
	if hw.DiskKnown && !diskOK {
		return FitFail
	}
	if !ramOK {
		// Ballooning makes MemTotal read low — warn rather than hard-fail when the
		// rest of the box fits (operator should reserve memory; see preflight).
		if hw.MemoryBallooned && cpuOK && diskOK {
			return FitWarn
		}
		if hw.RAMGiB+2 >= p.MinRAMGiB && cpuOK && diskOK {
			return FitWarn
		}
		return FitFail
	}
	if hw.CPUCores <= p.MinCPU || hw.RAMGiB <= p.MinRAMGiB+1 {
		return FitWarn
	}
	return FitOK
}

// SuggestLayout picks a default layout from hardware and optional pack.
func SuggestLayout(hw Hardware, pack PackID) Layout {
	lite, _ := PackByID(PackCommunityLite)
	if hw.RAMGiB < lite.MinRAMGiB {
		return LayoutLite
	}
	if pack != "" {
		if p, ok := PackByID(pack); ok && !p.SizedWithUs {
			if hw.RAMGiB >= p.MinRAMGiB {
				return p.DefaultLayout
			}
		}
	}
	switch {
	case hw.CPUCores >= 12 && hw.RAMGiB >= 48:
		return LayoutHA
	case hw.CPUCores >= 6 && hw.RAMGiB >= 16:
		return LayoutStandard
	default:
		return LayoutLite
	}
}

// BelowLiteRAMMinimum reports whether RAM is under Community Lite minimum (welcome screen).
func BelowLiteRAMMinimum(hw Hardware) bool {
	lite, ok := PackByID(PackCommunityLite)
	if !ok {
		return false
	}
	return hw.RAMGiB < lite.MinRAMGiB
}

func displayPackIDName(id PackID) string {
	if p, ok := PackByID(id); ok && p.Community {
		return "Community " + string(p.ID)
	}
	return string(id)
}

// IsCommunityPack returns whether the licence step can be skipped.
func IsCommunityPack(id PackID) bool {
	p, ok := PackByID(id)
	return ok && p.Community
}
