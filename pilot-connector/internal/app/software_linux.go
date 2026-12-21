//go:build linux

package app

// SoftwareProgress is the install-progress sink of the session helper's software job (the tray's
// on Windows). The Linux service gives it to its .deb enforcer (W7-LINUX L6).
func (a *App) SoftwareProgress() func(phase string, percent int, bytes, total int64) {
	return a.onSoftwareProgress
}
