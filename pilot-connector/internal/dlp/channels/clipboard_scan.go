package channels

// clipboardScanBytes: at most 64 KiB of a copied text is scanned, in memory (content.ScanText),
// on Linux and on Windows. The text is never written to disk (W10 A25, CTO Q8).
const clipboardScanBytes = 64 * 1024
