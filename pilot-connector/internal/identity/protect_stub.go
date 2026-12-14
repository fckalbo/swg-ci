//go:build !windows

package identity

func platformProtectors() (protect func([]byte) ([]byte, error), unprotect func([]byte) ([]byte, error)) {
	return nil, nil
}
