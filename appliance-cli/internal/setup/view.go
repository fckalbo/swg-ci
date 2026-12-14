package setup

import "github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"

// ViewState is render-only state (golden tests and Bubble Tea).
type ViewState struct {
	Step       int
	LangChoice int // 0=en, 1=fr on language step
	// HostnameSuggested: the hostname holds Setup's suggestion; the first typed
	// character replaces it (Backspace edits it).
	HostnameSuggested bool
	PackIndex         int
	EULAScrollTop     int
	EULAAccept        bool
	LicenceFocused    bool
	LicenceKey        string // in-memory only; never logged
	DeclineSelected   bool   // agreement focus on Decline
	StorageSub        int    // 0=main, 1=recovery display, 2=confirm last group
	RecoveryCode      string // in-memory only; never logged
	RecoveryConfirm   string
	RecoveryRetype    string // full code after interrupt (sub 4)
	ManualPass        string // TPM-absent path; never logged
	ManualPass2       string
	ManualPassFocus   int // 0=first, 1=confirm
	StorageError      string
	StorageBusy       bool
	DiskEncDone       bool
	ApplyConfirm      bool // review step: operator armed apply
	ApplyBusy         bool
	ApplyError        string
	ApplyDone         bool
	StackSummary      string
	SelfTestRunning   bool             // Self-test step: checks are running
	SelfTestReport    *selftest.Report // Self-test step: last result (nil = none yet)
	SelfTestErr       string           // report ran but could not be saved
	Field             int
	ProbeAck          bool
	ProbeBusy         bool
	LastProbeKey      string
	Disks             []BlockDev
	DiskIndex         int
	AdminPw2          string
	ConsolePw2        string
	TzPickIndex       int // 0..n-1 suggestion row; -1 none
	StorageDiskSel    int // -1 = "none" row, 0.. = disk index in Disks
}

// DefaultView returns a representative view for golden tests at each step.
func DefaultView(step int) ViewState {
	v := ViewState{Step: step, LangChoice: 0, PackIndex: 1, TzPickIndex: -1}
	switch step {
	case StepWelcome:
	case StepLanguage:
	case StepPack:
		v.PackIndex = 1 // Community Standard selected
	case StepAgreement:
		v.EULAScrollTop = 4
		v.EULAAccept = true
	case StepLicence:
		v.LicenceFocused = true
	case StepNetwork, StepNameTime, StepAccounts, StepCertificates, StepStorage:
		v.Field = 1
		v.AdminPw2 = "BatteryStaple2"
		v.ConsolePw2 = "BatteryStaple2"
		v.Disks = []BlockDev{{Path: "/dev/sdb", SizeGiB: 200, Model: "VDISK"}}
		v.StorageDiskSel = 0
	}
	return v
}
