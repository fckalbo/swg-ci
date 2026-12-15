package setup

import "fmt"

// EncryptPlanInfo is shown before first-boot re-encryption starts (W4-HW-d).
// EstimateMinutes is a planning figure only; live progress uses measured LUKS bytes.
type EncryptPlanInfo struct {
	DiskGiB         int
	EstimateMinutes int
}

// GiBPerEncryptMinute is a conservative planning rate for LUKS2 re-encryption
// (not used for live progress — that comes from cryptsetup --progress-json).
const GiBPerEncryptMinute = 8

// EncryptPlan builds the pre-encrypt summary for a disk of diskGiB.
func EncryptPlan(diskGiB int) EncryptPlanInfo {
	if diskGiB < 1 {
		diskGiB = 1
	}
	mins := (diskGiB + GiBPerEncryptMinute - 1) / GiBPerEncryptMinute
	if mins < 1 {
		mins = 1
	}
	return EncryptPlanInfo{DiskGiB: diskGiB, EstimateMinutes: mins}
}

// PlainSummary is the operator-facing sentence before encryption starts.
func (p EncryptPlanInfo) PlainSummary() string {
	return fmt.Sprintf(
		"This disk is %d GB. Amastan will use all of it, encrypted — about %d minutes.",
		p.DiskGiB, p.EstimateMinutes,
	)
}
