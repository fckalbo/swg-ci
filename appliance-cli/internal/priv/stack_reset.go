package priv

// ResetFailedBeforeDeliberateStackRestartArgs is the systemctl argv for deliberate restarts (W2-N).
func ResetFailedBeforeDeliberateStackRestartArgs() []string {
	return []string{"reset-failed", "amastan-stack.service", "docker.service"}
}

// ResetFailedBeforeDeliberateStackRestart clears systemd's failed state for the stack and
// Docker before a deliberate restart (W2-N). Never call this on the boot path.
func ResetFailedBeforeDeliberateStackRestart() {
	if LiveRoot() != "/" {
		return
	}
	_ = Command(BinSystemctl, ResetFailedBeforeDeliberateStackRestartArgs()...).Run()
}
