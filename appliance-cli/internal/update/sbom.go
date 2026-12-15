package update

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// VerifySBOM parses SBOM files listed in the manifest and checks image digests match.
func VerifySBOM(bundleDir string, m *Manifest) error {
	if len(m.SBOM) == 0 {
		return fmt.Errorf("update: manifest.sbom is empty")
	}
	wantDigests := map[string]string{}
	for _, img := range m.Images {
		wantDigests[img.Name] = img.Digest
	}
	parsed := 0
	for _, rel := range m.SBOM {
		rel = filepath.Clean(rel)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return fmt.Errorf("update: bad sbom path %q", rel)
		}
		f, err := openUntrustedUnder(bundleDir, rel)
		if err != nil {
			return fmt.Errorf("update: sbom %s: %w", rel, err)
		}
		raw, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("update: sbom %s: %w", rel, err)
		}
		if len(raw) == 0 {
			return fmt.Errorf("update: sbom %s is empty", rel)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("update: sbom %s unparseable: %w", rel, err)
		}
		names := sbomComponentNames(doc)
		if len(names) == 0 {
			return fmt.Errorf("update: sbom %s has no components", rel)
		}
		for name, dig := range wantDigests {
			found := false
			for _, n := range names {
				if n.name == name && (strings.Contains(n.version, dig) || strings.Contains(n.hash, strings.TrimPrefix(dig, "sha256:"))) {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("update: sbom %s missing image %s digest %s", rel, name, dig)
			}
		}
		parsed++
	}
	if parsed == 0 {
		return fmt.Errorf("update: no sbom parsed")
	}
	return nil
}

type sbomName struct {
	name, version, hash string
}

func sbomComponentNames(doc map[string]any) []sbomName {
	var out []sbomName
	if comps, ok := doc["components"].([]any); ok { // CycloneDX
		for _, c := range comps {
			m, ok := c.(map[string]any)
			if !ok {
				continue
			}
			n := sbomName{name: str(m["name"]), version: str(m["version"])}
			if hashes, ok := m["hashes"].([]any); ok {
				for _, h := range hashes {
					hm, ok := h.(map[string]any)
					if !ok {
						continue
					}
					n.hash += str(hm["content"])
				}
			}
			out = append(out, n)
		}
	}
	if pkgs, ok := doc["packages"].([]any); ok { // SPDX
		for _, p := range pkgs {
			m, ok := p.(map[string]any)
			if !ok {
				continue
			}
			n := sbomName{name: str(m["name"]), version: str(m["versionInfo"])}
			if hashes, ok := m["checksums"].([]any); ok {
				for _, h := range hashes {
					hm, ok := h.(map[string]any)
					if !ok {
						continue
					}
					n.hash += str(hm["checksumValue"])
				}
			}
			out = append(out, n)
		}
	}
	return out
}

func str(v any) string {
	if v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}
