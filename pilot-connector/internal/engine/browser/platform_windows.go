//go:build windows

package browser

import (
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"golang.org/x/sys/windows/registry"
)

func platformBrowserHooks() (
	apply func(browser domain.BrowserPolicy) error,
	observe func() (ok bool, err error),
) {
	return applyWinBrowser, observeWinBrowser
}

func applyWinBrowser(browser domain.BrowserPolicy) error {
	if err := writePolicyHive(`SOFTWARE\Policies\Microsoft\Edge`, browser.Edge); err != nil {
		_ = writePolicyHiveCU(`SOFTWARE\Policies\Microsoft\Edge`, browser.Edge)
	}
	if err := writePolicyHive(`SOFTWARE\Policies\Google\Chrome`, browser.Chrome); err != nil {
		_ = writePolicyHiveCU(`SOFTWARE\Policies\Google\Chrome`, browser.Chrome)
	}
	if err := writePolicyHive(`SOFTWARE\Policies\Mozilla\Firefox`, browser.Firefox); err != nil {
		_ = writePolicyHiveCU(`SOFTWARE\Policies\Mozilla\Firefox`, browser.Firefox)
	}
	if err := writePolicyHive(`SOFTWARE\Policies\BraveSoftware\Brave`, browser.Brave); err != nil {
		_ = writePolicyHiveCU(`SOFTWARE\Policies\BraveSoftware\Brave`, browser.Brave)
	}
	return nil
}

func writePolicyHive(path string, values map[string]any) error {
	if len(values) == 0 {
		return nil
	}
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return writeValues(key, values)
}

func writePolicyHiveCU(path string, values map[string]any) error {
	if len(values) == 0 {
		return nil
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return writeValues(key, values)
}

func writeValues(key registry.Key, values map[string]any) error {
	for k, v := range values {
		switch t := v.(type) {
		case string:
			if err := key.SetStringValue(k, t); err != nil {
				return err
			}
		case float64:
			if err := key.SetDWordValue(k, uint32(t)); err != nil {
				return err
			}
		case int:
			if err := key.SetDWordValue(k, uint32(t)); err != nil {
				return err
			}
		case int64:
			if err := key.SetDWordValue(k, uint32(t)); err != nil {
				return err
			}
		case bool:
			dw := uint32(0)
			if t {
				dw = 1
			}
			if err := key.SetDWordValue(k, dw); err != nil {
				return err
			}
		}
	}
	return nil
}

func observeWinBrowser() (bool, error) {
	paths := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Edge`},
		{registry.CURRENT_USER, `SOFTWARE\Policies\Microsoft\Edge`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Policies\Google\Chrome`},
		{registry.CURRENT_USER, `SOFTWARE\Policies\Google\Chrome`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Policies\Mozilla\Firefox`},
		{registry.CURRENT_USER, `SOFTWARE\Policies\Mozilla\Firefox`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Policies\BraveSoftware\Brave`},
		{registry.CURRENT_USER, `SOFTWARE\Policies\BraveSoftware\Brave`},
	}
	for _, p := range paths {
		key, err := registry.OpenKey(p.root, p.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := key.ReadValueNames(-1)
		key.Close()
		if registryValuesPresent(names, err) {
			return true, nil
		}
	}
	return false, nil
}
