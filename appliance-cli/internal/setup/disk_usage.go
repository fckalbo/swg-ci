package setup

// Disk usage alert thresholds for System › Health (W4-HW-d).
const (
	DiskUsageWarnPercent = 80
	DiskUsageCritPercent = 90
)

// DiskUsageReport is the breakdown shown on Health (bytes; categories are keys).
type DiskUsageReport struct {
	TotalBytes int64
	UsedBytes  int64
	ByCategory map[string]int64 // logs, activity, evidence, backups, images, …
}

// UsedPercent is 0–100; 0 when total is unknown.
func (u DiskUsageReport) UsedPercent() int {
	if u.TotalBytes <= 0 {
		return 0
	}
	return int((u.UsedBytes * 100) / u.TotalBytes)
}

// AlertLevel returns "warn", "crit", or "" when under the warn threshold.
func (u DiskUsageReport) AlertLevel() string {
	p := u.UsedPercent()
	switch {
	case p >= DiskUsageCritPercent:
		return "crit"
	case p >= DiskUsageWarnPercent:
		return "warn"
	default:
		return ""
	}
}
