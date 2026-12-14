//go:build !windows

package osuser

func lookupInteractive() string {
	return ""
}
