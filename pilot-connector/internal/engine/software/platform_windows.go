//go:build windows

package software

import (
	"context"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"
	"golang.org/x/sys/windows/registry"
)

func platformSoftwareHooks() (
	inventory func() ([]domain.InstalledBrowser, error),
	runMSI func(ctx context.Context, path string) error,
) {
	return listInstalledBrowsers, runSilentMSI
}

func runSilentMSI(ctx context.Context, path string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := hiddenexec.Command("msiexec", "/i", path, "/qn", "/norestart")
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func listInstalledBrowsers() ([]domain.InstalledBrowser, error) {
	roots := []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER}
	paths := []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
	seen := map[string]string{}
	for _, root := range roots {
		for _, path := range paths {
			key, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			names, err := key.ReadSubKeyNames(0)
			if err != nil {
				key.Close()
				continue
			}
			for _, name := range names {
				sub, err := registry.OpenKey(key, name, registry.QUERY_VALUE)
				if err != nil {
					continue
				}
				display, _, _ := sub.GetStringValue("DisplayName")
				version, _, _ := sub.GetStringValue("DisplayVersion")
				sub.Close()
				id := classifyBrowser(name, display)
				if id == "" {
					continue
				}
				if _, ok := seen[id]; !ok {
					seen[id] = strings.TrimSpace(version)
				}
			}
			key.Close()
		}
	}
	out := make([]domain.InstalledBrowser, 0, len(seen))
	for id, ver := range seen {
		out = append(out, domain.InstalledBrowser{ID: id, Version: ver})
	}
	return out, nil
}
