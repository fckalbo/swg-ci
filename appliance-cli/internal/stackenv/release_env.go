package stackenv

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

const defaultReleaseEnv = "/etc/amastan/release.env"

// ReleaseEnvPath is baked at image build from export manifest git_ref (not the source tree ref).
func ReleaseEnvPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_RELEASE_ENV_FORCE"); ok && p != "" {
		return p
	}
	return defaultReleaseEnv
}

// LoadReleaseEnv reads /etc/amastan/release.env (AMASTAN_PRODUCT_IMAGE_TAG, Goblin image refs).
func LoadReleaseEnv() (SecretVars, error) {
	path := ReleaseEnvPath()
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("missing %s — release image must record export manifest git_ref as AMASTAN_PRODUCT_IMAGE_TAG", path)
		}
		return nil, err
	}
	defer f.Close()
	out := SecretVars{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	tag := strings.TrimSpace(out["AMASTAN_PRODUCT_IMAGE_TAG"])
	if tag == "" {
		return nil, fmt.Errorf("%s: AMASTAN_PRODUCT_IMAGE_TAG is required", path)
	}
	return out, nil
}

// MergeReleaseEnv overlays release-time image pins (override SKU/lab defaults).
func MergeReleaseEnv(vars SecretVars) error {
	rel, err := LoadReleaseEnv()
	if err != nil {
		return err
	}
	for k, v := range rel {
		vars[k] = v
	}
	return nil
}
