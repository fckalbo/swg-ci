//go:build !windows

package browser

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"

func platformBrowserHooks() (
	apply func(browser domain.BrowserPolicy) error,
	observe func() (ok bool, err error),
) {
	return nil, func() (bool, error) { return true, nil }
}
