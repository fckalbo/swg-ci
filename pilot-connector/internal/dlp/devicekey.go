package dlp

// DeviceSpoolKey returns the per-device spool key (AG-01), creating it on first use. The endpoint
// activity sensor (W7 AS-4) derives its own spool key from it, so its records survive token
// renewals, CA updates and re-enrolments like the DLP spool's, and never open as DLP records.
func DeviceSpoolKey() ([]byte, error) {
	return loadOrCreateSpoolKey()
}
