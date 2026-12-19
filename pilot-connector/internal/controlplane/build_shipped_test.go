//go:build !lab

package controlplane

// labBuild: PILOT_INSECURE_SKIP_VERIFY is honoured on an unpinned agent only in lab builds (F-128).
const labBuild = false
