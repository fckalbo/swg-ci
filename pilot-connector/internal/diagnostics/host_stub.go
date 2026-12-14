//go:build !windows

package diagnostics

type hostInfo struct {
	Hostname     string
	Domain       string
	DomainJoined bool
	IPAddresses  []string
	OS           string
}

func collectHostInfo() hostInfo {
	return hostInfo{OS: "unknown"}
}

func agentProcessRunning() (bool, string) {
	return false, "Windows only"
}
