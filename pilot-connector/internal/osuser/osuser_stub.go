//go:build !windows && !linux

package osuser

func lookupInteractive() string {
	return ""
}
