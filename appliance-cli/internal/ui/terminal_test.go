package ui

import (
	"os"
	"testing"
)

func TestDetectGlyphUTF8(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"empty term ascii", map[string]string{"TERM": "", "LANG": "C.UTF-8"}, false},
		{"linux term ascii", map[string]string{"TERM": "linux", "LANG": "C.UTF-8"}, false},
		{"dumb term ascii", map[string]string{"TERM": "dumb", "LANG": "en_US.UTF-8"}, false},
		{"xterm utf8 lang", map[string]string{"TERM": "xterm-256color", "LANG": "C.UTF-8"}, true},
		{"lc_all overrides lang", map[string]string{"TERM": "xterm", "LANG": "POSIX", "LC_ALL": "en_US.UTF-8"}, true},
		{"lc_ctype utf8", map[string]string{"TERM": "xterm", "LANG": "", "LC_CTYPE": "C.UTF-8"}, true},
		{"posix no utf", map[string]string{"TERM": "xterm-256color", "LANG": "POSIX"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			save := map[string]string{
				"TERM":     os.Getenv("TERM"),
				"LANG":     os.Getenv("LANG"),
				"LC_ALL":   os.Getenv("LC_ALL"),
				"LC_CTYPE": os.Getenv("LC_CTYPE"),
			}
			t.Cleanup(func() {
				for k, v := range save {
					if v == "" {
						_ = os.Unsetenv(k)
					} else {
						_ = os.Setenv(k, v)
					}
				}
			})
			for k := range save {
				_ = os.Unsetenv(k)
			}
			for k, v := range tc.env {
				if v == "" {
					_ = os.Unsetenv(k)
				} else {
					_ = os.Setenv(k, v)
				}
			}
			if got := DetectGlyphUTF8(); got != tc.want {
				t.Fatalf("DetectGlyphUTF8() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestThemeGlyphMethods(t *testing.T) {
	utf8 := NewTheme(ColorNone)
	utf8.GlyphUTF8 = true
	ascii := NewTheme(ColorNone)
	ascii.GlyphUTF8 = false

	if utf8.CheckMark(true) != "[✓]" || ascii.CheckMark(true) != "[x]" {
		t.Fatal("CheckMark")
	}
	if utf8.FocusMarker() != "▸" || ascii.FocusMarker() != ">" {
		t.Fatal("FocusMarker")
	}
	if utf8.OkFail(false) != "FAIL" || ascii.OkFail(false) != "X" {
		t.Fatal("OkFail")
	}
}
