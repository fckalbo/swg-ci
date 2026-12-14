package content

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Hit is a local sensitive-information-type match.
type Hit struct {
	Signal string
	Label  string // sensitivity hint: Confidential | Restricted | Internal
}

var sitRules = []struct {
	Signal string
	Label  string
	Re     *regexp.Regexp
}{
	{"pci_pan", "Confidential", regexp.MustCompile(`\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13})\b`)},
	{"us_ssn", "Confidential", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)},
	{"aws_key", "Restricted", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"private_key", "Restricted", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{"iban", "Internal", regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`)},
}

// HashFileStream returns SHA-256 hex and size without loading the whole file into RAM.
func HashFileStream(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ScanFileText reads up to maxBytes of text-like content and runs SIT regexes.
func ScanFileText(path string, maxBytes int64) []Hit {
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".exe", ".dll", ".sys", ".png", ".jpg", ".jpeg", ".gif", ".zip", ".7z", ".rar", ".pdf":
		// Skip binary-heavy types for Day-1 text scan (PDF OCR is Phase 2).
		if ext != ".pdf" && ext != "" {
			return pathHeuristic(path)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return pathHeuristic(path)
	}
	defer f.Close()
	buf := make([]byte, maxBytes)
	n, _ := io.ReadFull(f, buf)
	if n <= 0 {
		return pathHeuristic(path)
	}
	buf = buf[:n]
	if !utf8.Valid(buf) {
		// Likely binary — path heuristics only.
		return pathHeuristic(path)
	}
	text := string(buf)
	var hits []Hit
	for _, rule := range sitRules {
		if rule.Re.MatchString(text) {
			hits = append(hits, Hit{Signal: rule.Signal, Label: rule.Label})
		}
	}
	if len(hits) == 0 {
		return pathHeuristic(path)
	}
	return hits
}

func pathHeuristic(path string) []Hit {
	lower := strings.ToLower(path)
	markers := []struct {
		Sub   string
		Label string
		Sig   string
	}{
		{"finance", "Confidential", "path_finance"},
		{"payroll", "Confidential", "path_payroll"},
		{"\\hr\\", "Confidential", "path_hr"},
		{"/hr/", "Confidential", "path_hr"},
		{"secret", "Restricted", "path_secret"},
		{"confidential", "Confidential", "path_label"},
	}
	for _, m := range markers {
		if strings.Contains(lower, m.Sub) {
			return []Hit{{Signal: m.Sig, Label: m.Label}}
		}
	}
	return nil
}

// PrimaryHit returns the strongest hit for labeling an event.
func PrimaryHit(hits []Hit) (signal, label string) {
	rank := map[string]int{"Restricted": 3, "Confidential": 2, "Internal": 1}
	best := 0
	for _, h := range hits {
		if rank[h.Label] > best {
			best = rank[h.Label]
			signal, label = h.Signal, h.Label
		}
	}
	return
}
