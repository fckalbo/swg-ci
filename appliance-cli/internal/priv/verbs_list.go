package priv

// AllVerbNames is the complete allowlisted verb list (ssh-gate must match).
func AllVerbNames() []string {
	return []string{
		VerbSetHostname,
		VerbSetTimezone,
		VerbSetNTP,
		VerbRuntimeSet,
		VerbNetplanWrite,
		VerbNetplanApply,
		VerbNetplanRollback,
		VerbApplyRollback,
		VerbProbeGateway,
		VerbUserEnsure,
		VerbDiskEnrolStep,
		VerbDiskStatus,
		VerbMarkDiskEncryptionRequired,
		VerbStackDotenvInstall,
		VerbGoblinRenderEnv,
		VerbGoblinInstallFirewall,
		VerbSetupFinish,
		VerbConsolePasswordInstall,
		VerbAdminNameSet,
		VerbStackRestart,
		VerbHostFirewallApply,
		VerbGrubPasswordInstall,
		// Support-menu only (F-110): amastan-breakglass → amastan-priv; not on ssh-gate.
		VerbChangeMgmtAddress,
		VerbChangeDataAddress,
		// Stack prepare only (W3-K): lib-stack-prepare.sh runs it as root; not on ssh-gate.
		VerbStackDotenvMergeMissing,
		// W4-HW-d storage: console / Health only (not on ssh-gate).
		VerbGrowRoot,
		VerbDataDiskEnrol,
		// W4-U: console/root only; never over SSH.
		VerbUpdateStage,
		VerbUpdateApply,
		VerbUpdateRollback,
		VerbUpdateBootRecover,
		// W9-2: amastan-agent only (metrics push); never over SSH.
		VerbMetricsPush,
		// W9-6: amastan-agent only ("Use my monitoring"); never over SSH.
		VerbOwnMonitoring,
		// W9-4: host agent only (Sign-in page); never over SSH.
		VerbKeycloakBrokerApply,
		VerbKeycloakBrokerTest,
	}
}
