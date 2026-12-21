package dlp

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Round 2: one DLP flush at a time on the PC. The service (reconcile FlushDLP) and the CLI
// (swg-agent-cli dlp-flush) are separate processes; without this both could send the same
// snapshot. The lock is an OS file lock (flock on Unix, LockFileEx on Windows) on
// dlp-spool.flush.lock: the OS releases it when the holder exits or crashes, so there is no
// stale lock to clean up, and the file itself is never deleted.

// ErrFlushBusy: another flush holds the lock. Nothing was sent; the spool stays for it.
var ErrFlushBusy = errors.New("another DLP flush is running on this PC; the spool is left to it")

var flushMu sync.Mutex

func flushLockPath() string {
	return filepath.Join(state.Dir(), "dlp-spool.flush.lock")
}

// LockFlush takes the flush lock without waiting. It returns ErrFlushBusy when another flush,
// in this process or another, holds it. If the lock file cannot be opened at all (full disk on
// first use, broken ACL) the flush goes on with the in-process lock only: a cross-process race
// then means records may be resent, never lost, and the agent does not stop.
func LockFlush() (unlock func(), err error) {
	if !flushMu.TryLock() {
		return nil, ErrFlushBusy
	}
	f, err := openFlushLock()
	if err != nil {
		log.Printf("dlp flush lock unavailable (%v); flushing with the in-process lock only", err)
		return flushMu.Unlock, nil
	}
	if err := lockFile(f); err != nil {
		_ = f.Close()
		if errors.Is(err, ErrFlushBusy) {
			flushMu.Unlock()
			return nil, ErrFlushBusy
		}
		log.Printf("dlp flush lock failed (%v); flushing with the in-process lock only", err)
		return flushMu.Unlock, nil
	}
	return func() {
		_ = unlockFile(f)
		_ = f.Close()
		flushMu.Unlock()
	}, nil
}

func openFlushLock() (*os.File, error) {
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return nil, err
	}
	return os.OpenFile(flushLockPath(), os.O_CREATE|os.O_RDWR, 0o600)
}
