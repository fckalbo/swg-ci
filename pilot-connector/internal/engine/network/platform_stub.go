//go:build !windows

package network

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"

func platformProxyHooks() (
	applyPAC func(pacFile string, lock bool) error,
	applyDirect func(net domain.NetworkPolicy) error,
	read func() (mode, pacURL string, err error),
) {
	return nil, nil, func() (string, string, error) { return "none", "", nil }
}
