package tlsbump

import (
	"context"
	"log"
	"os"
	"time"
)

const caPollInterval = 500 * time.Millisecond

type fileFingerprint struct {
	certMod time.Time
	keyMod  time.Time
}

func (f fileFingerprint) equal(other fileFingerprint) bool {
	return f.certMod.Equal(other.certMod) && f.keyMod.Equal(other.keyMod)
}

func readCAFingerprint(certPath, keyPath string) (fileFingerprint, error) {
	ci, err := os.Stat(certPath)
	if err != nil {
		return fileFingerprint{}, err
	}
	ki, err := os.Stat(keyPath)
	if err != nil {
		return fileFingerprint{}, err
	}
	return fileFingerprint{certMod: ci.ModTime(), keyMod: ki.ModTime()}, nil
}

// WatchCAFiles polls the CA PEM paths and calls reload when both files change.
// It returns when ctx is cancelled.
func WatchCAFiles(ctx context.Context, certPath, keyPath string, minter *Minter, logger *log.Logger) {
	WatchCAFilesWithInterval(ctx, certPath, keyPath, minter, logger, caPollInterval)
}

// WatchCAFilesWithInterval is like WatchCAFiles but with a custom poll interval (tests).
func WatchCAFilesWithInterval(ctx context.Context, certPath, keyPath string, minter *Minter, logger *log.Logger, interval time.Duration) {
	if logger == nil {
		logger = log.Default()
	}
	if interval <= 0 {
		interval = caPollInterval
	}
	last, err := readCAFingerprint(certPath, keyPath)
	if err != nil {
		logger.Printf("tls-bump: CA watch: %v", err)
		return
	}
	logger.Printf("tls-bump: watching CA cert=%s key=%s every %s", certPath, keyPath, interval)
	var (
		pendingFP     fileFingerprint
		pendingFail   int
		trackingMatch bool
	)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fp, err := readCAFingerprint(certPath, keyPath)
			if err != nil {
				continue
			}
			if fp.equal(last) {
				trackingMatch = false
				pendingFail = 0
				continue
			}
			ca, err := LoadCAFiles(certPath, keyPath)
			if err != nil {
				if !trackingMatch || !fp.equal(pendingFP) {
					pendingFP = fp
					pendingFail = 1
					trackingMatch = true
				} else {
					pendingFail++
				}
				if pendingFail >= 3 {
					logger.Printf("tls-bump: ERROR CA reload failed after %d polls cert=%s key=%s: %v",
						pendingFail, certPath, keyPath, err)
				} else {
					logger.Printf("tls-bump: CA reload skipped: %v", err)
				}
				continue
			}
			trackingMatch = false
			pendingFail = 0
			last = fp
			if minter.hasCA(ca) {
				// Files rewritten, pair unchanged (e.g. the key renamed into place
				// before the cert): keep the CA, its leaf cache and its CRL.
				logger.Printf("tls-bump: CA files changed, same CA kept subject=%q", ca.Cert.Subject.String())
				continue
			}
			minter.ReloadCA(ca)
			logger.Printf("tls-bump: reloaded CA subject=%q not_after=%s",
				ca.Cert.Subject.String(), ca.Cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}
}
