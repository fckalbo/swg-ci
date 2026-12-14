package ui

import (
	"embed"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed i18n/en.yaml i18n/fr.yaml i18n/ar.yaml
var localeFS embed.FS

// Lang is a supported UI language code.
type Lang string

const (
	LangEN Lang = "en"
	LangFR Lang = "fr"
)

// Catalog holds translated strings for one language.
type Catalog struct {
	lang     Lang
	messages map[string]string
}

// LoadCatalog parses embedded YAML for lang.
func LoadCatalog(lang Lang) (*Catalog, error) {
	path := fmt.Sprintf("i18n/%s.yaml", lang)
	raw, err := localeFS.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var messages map[string]string
	if err := yaml.Unmarshal(raw, &messages); err != nil {
		return nil, err
	}
	return &Catalog{lang: lang, messages: messages}, nil
}

// DefaultCatalog returns English strings.
func DefaultCatalog() *Catalog {
	c, err := LoadCatalog(LangEN)
	if err != nil {
		return &Catalog{lang: LangEN, messages: map[string]string{}}
	}
	return c
}

// T returns the translation for key, or key if missing.
func (c *Catalog) T(key string) string {
	if c == nil || c.messages == nil {
		return key
	}
	if v, ok := c.messages[key]; ok {
		return v
	}
	return key
}

// Tf formats a translated string with fmt-style verbs in the value.
func (c *Catalog) Tf(key string, args ...any) string {
	return fmt.Sprintf(c.T(key), args...)
}

// LangTag returns the BCP-47-ish tag for the catalog.
func (c *Catalog) Lang() Lang {
	if c == nil {
		return LangEN
	}
	return c.lang
}

// ParseLang normalises user input.
func ParseLang(s string) Lang {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "fr", "fra", "french", "français":
		return LangFR
	default:
		return LangEN
	}
}
