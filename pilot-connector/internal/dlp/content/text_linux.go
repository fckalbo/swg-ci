//go:build linux

package content

// ScanText runs the same sensitive-information rules as ScanFileText on text held in memory (the
// Linux clipboard channel: the text is never written to a temporary file). At most maxBytes are
// scanned.
func ScanText(text string, maxBytes int) []Hit {
	if maxBytes <= 0 {
		maxBytes = 64 * 1024
	}
	if len(text) > maxBytes {
		text = text[:maxBytes]
	}
	var hits []Hit
	for _, rule := range sitRules {
		if rule.Re.MatchString(text) {
			hits = append(hits, Hit{Signal: rule.Signal, Label: rule.Label})
		}
	}
	return hits
}
