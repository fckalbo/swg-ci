package dlp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Spool: append-only, length-prefixed AES-GCM records (no full-file rewrite per event).
//
// AG-01: records are sealed with the per-device spool key (spoolkey.go), never with a key derived
// from the device token, which changes on every renewal (~23 days) and re-enrol. The token-keyed
// v2 file of earlier agents, and the v1 file, are migrated with the token the caller passes: on
// the first run of this agent the old token is still the current one. A record that cannot be
// opened is moved to the quarantine file and counted (QuarantineCount), never deleted.
//
// AG-02: a flush reads a snapshot and removes only the records it sent (CommitSpool). Records
// appended while it was sending stay for the next flush.

var spoolV2Mu sync.Mutex

func spoolCurrentPath() string {
	return filepath.Join(state.Dir(), "dlp-spool.v3.enc")
}

// spoolV2Path is the token-keyed spool of earlier agents (migrated, then removed).
func spoolV2Path() string {
	return filepath.Join(state.Dir(), "dlp-spool.v2.enc")
}

// quarantinePath holds records the agent could not open, as they were found.
func quarantinePath() string {
	return filepath.Join(state.Dir(), "dlp-spool.quarantine")
}

// quarantineDroppedPath holds how many quarantined records were dropped (cap or write failure).
func quarantineDroppedPath() string {
	return filepath.Join(state.Dir(), "dlp-spool.quarantine.dropped")
}

// quarantineMaxBytes caps the quarantine file. A spooled DLP record is about 0.3 to 0.6 KB (JSON
// event metadata, no file content, plus 32 bytes of framing and GCM), so 5 MiB keeps roughly
// 10,000 unreadable records: more than any realistic offline backlog, while the disk use under
// ProgramData stays bounded and the whole file can be rewritten in one go when it is trimmed.
const quarantineMaxBytes = 5 << 20

// droppedPending counts drops not yet written to quarantineDroppedPath (full disk). Guarded by
// spoolV2Mu; reported with the persisted count and written on the next successful update.
var droppedPending int

// spoolKey is the token-derived key of the legacy v2 spool. Used only to migrate it.
func spoolKey(deviceToken string) []byte {
	sum := sha256.Sum256([]byte("swg-dlp-spool-v2|" + deviceToken))
	return sum[:]
}

// AppendSpoolV2 appends one record sealed with the device spool key. deviceToken is used only to
// migrate a legacy spool still written under it.
func AppendSpoolV2(deviceToken string, ev Event) error {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	if err := migrateLocked(deviceToken); err != nil {
		log.Printf("dlp spool migrate: %v", err)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	key, err := loadOrCreateSpoolKey()
	if err != nil {
		return err
	}
	rec, err := sealRecord(line, key)
	if err != nil {
		return err
	}
	return appendFrames(spoolCurrentPath(), [][]byte{rec})
}

// Snapshot is what a flush read: its events, and the exact spool prefix they came from.
type Snapshot struct {
	Events []Event
	size   int
	sum    [sha256.Size]byte
}

// SnapshotSpool returns every readable record. Unreadable records are moved to quarantine first,
// so the snapshot prefix holds only the records returned.
func SnapshotSpool(deviceToken string) (Snapshot, error) {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	if err := migrateLocked(deviceToken); err != nil {
		log.Printf("dlp spool migrate: %v", err)
	}
	return snapshotLocked()
}

// LoadSpoolV2 returns every readable record (see SnapshotSpool).
func LoadSpoolV2(deviceToken string) ([]Event, error) {
	snap, err := SnapshotSpool(deviceToken)
	return snap.Events, err
}

// CommitSpool removes the records of snap, which were sent, and keeps everything appended since.
// If the snapshot prefix changed (another flush committed first), nothing is removed.
func CommitSpool(snap Snapshot) error {
	if snap.size == 0 {
		return nil
	}
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	raw, err := os.ReadFile(spoolCurrentPath())
	if err != nil {
		return err
	}
	if len(raw) < snap.size || sha256.Sum256(raw[:snap.size]) != snap.sum {
		return errors.New("dlp spool changed during the flush; the sent records stay for the next flush")
	}
	return replaceSpoolLocked(raw[snap.size:])
}

// MigrateSpool moves a legacy (token-keyed) spool to the device spool key. Call it with the
// current token before the token is renewed or replaced.
func MigrateSpool(deviceToken string) error {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	return migrateLocked(deviceToken)
}

// QuarantineCount is the number of records kept in quarantine because they could not be opened.
func QuarantineCount() (int, error) {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	raw, err := os.ReadFile(quarantinePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	frames, tail := splitFrames(raw)
	n := len(frames)
	if len(tail) > 0 {
		n++
	}
	return n, nil
}

func snapshotLocked() (Snapshot, error) {
	raw, err := os.ReadFile(spoolCurrentPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Snapshot{}, nil
		}
		return Snapshot{}, err
	}
	if len(raw) == 0 {
		return Snapshot{}, nil
	}
	key, err := loadOrCreateSpoolKey()
	if err != nil {
		// The key is unreadable, not the records: leave them in place.
		return Snapshot{}, err
	}
	frames, tail := splitFrames(raw)
	var good, bad [][]byte
	var events []Event
	for _, rec := range frames {
		ev, ok := openEvent(rec, key)
		if !ok {
			bad = append(bad, rec)
			continue
		}
		good = append(good, rec)
		events = append(events, ev)
	}
	if len(tail) > 0 {
		bad = append(bad, tail)
	}
	if len(bad) > 0 {
		// Never blocks: a quarantine that cannot be written counts the records as dropped.
		quarantineLocked(bad)
		rewritten := encodeFrames(good)
		if err := replaceSpoolLocked(rewritten); err != nil {
			// The prefix keeps the unreadable records, already quarantined or counted as dropped,
			// so a commit may trim them; until then the next read can quarantine them again.
			log.Printf("dlp spool: rewrite after quarantine failed: %v", err)
		} else {
			raw = rewritten
		}
	}
	return Snapshot{Events: events, size: len(raw), sum: sha256.Sum256(raw)}, nil
}

// migrateLocked moves the legacy v2 and v1 spools, opened with keys derived from deviceToken, to
// the current spool. What the token cannot open goes to quarantine. Without a token nothing moves.
func migrateLocked(deviceToken string) error {
	if deviceToken == "" {
		return nil
	}
	err := migrateFilesLocked(deviceToken)
	v2Left, v1Left := fileExists(spoolV2Path()), fileExists(spoolPath())
	if err != nil {
		// Round 3 (review P2): the token may change before the next try (refresh and enrol are
		// never blocked). Keep the key this token derives for each legacy file still there, so its
		// records stay readable and the migration can retry under the next token.
		keys := map[string][]byte{}
		if v2Left {
			keys["v2"] = spoolKey(deviceToken)
		}
		if v1Left {
			keys["v1"] = deriveKey(deviceToken)
		}
		if serr := saveLegacyKeys(keys); serr != nil {
			log.Printf("dlp spool: legacy key not saved (%v); records of the old token may end in quarantine", serr)
		}
		return err
	}
	pruneLegacyKeys(map[string]bool{"v2": !v2Left, "v1": !v1Left})
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// migrateFilesLocked moves the legacy files, trying the current token's keys then saved legacy keys.
func migrateFilesLocked(deviceToken string) error {
	v2, err := os.ReadFile(spoolV2Path())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	spoolMu.Lock()
	defer spoolMu.Unlock()
	v1, err1 := os.ReadFile(spoolPath())
	if err1 != nil && !errors.Is(err1, os.ErrNotExist) {
		return err1
	}
	if v2 == nil && v1 == nil {
		return nil
	}
	key, err := loadOrCreateSpoolKey()
	if err != nil {
		return err
	}
	var moved, bad [][]byte
	if v2 != nil {
		frames, tail := splitFrames(v2)
		keys := append([][]byte{spoolKey(deviceToken)}, loadLegacyKeys("v2")...)
		for _, rec := range frames {
			plain, err := openWithAny(rec, keys)
			if err != nil || !json.Valid(plain) {
				bad = append(bad, rec)
				continue
			}
			sealed, err := sealRecord(plain, key)
			if err != nil {
				return err
			}
			moved = append(moved, sealed)
		}
		if len(tail) > 0 {
			bad = append(bad, tail)
		}
	}
	if v1 != nil && len(v1) > 0 {
		var plain []byte
		err := errors.New("no key")
		for _, k := range append([][]byte{deriveKey(deviceToken)}, loadLegacyKeys("v1")...) {
			if plain, err = decrypt(v1, k); err == nil {
				break
			}
		}
		if err != nil {
			bad = append(bad, v1)
		} else {
			for _, line := range splitLines(plain) {
				if len(bytes.TrimSpace(line)) == 0 {
					continue
				}
				sealed, err := sealRecord(line, key)
				if err != nil {
					return err
				}
				if json.Valid(line) {
					moved = append(moved, sealed)
				} else {
					bad = append(bad, sealed)
				}
			}
		}
	}
	// Quarantine first, then the current spool, then remove the legacy files: a crash in between
	// can duplicate a record, never lose one.
	quarantineLocked(bad)
	if err := appendFrames(spoolCurrentPath(), moved); err != nil {
		return err
	}
	if v2 != nil {
		if err := os.Remove(spoolV2Path()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if v1 != nil {
		if err := os.Remove(spoolPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// quarantineLocked keeps recs in the quarantine file, newest last, within quarantineMaxBytes:
// when full the oldest records are dropped first. It never fails: records it cannot keep (full
// disk, unreadable file) are counted as dropped, so a quarantine problem never stops the agent.
func quarantineLocked(recs [][]byte) {
	if len(recs) == 0 {
		return
	}
	existing, err := os.ReadFile(quarantinePath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("dlp spool quarantine unreadable (%v): %d record(s) dropped", err, len(recs))
		addDroppedLocked(len(recs))
		return
	}
	frames, tail := splitFrames(existing)
	if len(tail) > 0 {
		frames = append(frames, tail)
	}
	all := append(frames, recs...)
	total := 0
	for _, rec := range all {
		total += 4 + len(rec)
	}
	trimmed := 0
	for total > quarantineMaxBytes && len(all) > 0 {
		total -= 4 + len(all[0])
		all = all[1:]
		trimmed++
	}
	if err := state.WriteAtomic(quarantinePath(), encodeFrames(all), 0o600); err != nil {
		// The old quarantine file is unchanged; only the new records are lost.
		log.Printf("dlp spool quarantine write failed (%v): %d record(s) dropped", err, len(recs))
		addDroppedLocked(len(recs))
		return
	}
	log.Printf("dlp spool: %d unreadable record(s) moved to quarantine", len(recs))
	if trimmed > 0 {
		log.Printf("dlp spool quarantine full (%d bytes): %d oldest record(s) dropped", quarantineMaxBytes, trimmed)
		addDroppedLocked(trimmed)
	}
}

func readDroppedLocked() int {
	raw, err := os.ReadFile(quarantineDroppedPath())
	if err != nil {
		return 0
	}
	var v struct {
		Dropped int `json:"dropped"`
	}
	if json.Unmarshal(raw, &v) != nil || v.Dropped < 0 {
		return 0
	}
	return v.Dropped
}

func addDroppedLocked(n int) {
	droppedPending += n
	raw, _ := json.Marshal(map[string]int{"dropped": readDroppedLocked() + droppedPending})
	if err := state.WriteAtomic(quarantineDroppedPath(), raw, 0o600); err != nil {
		log.Printf("dlp spool: drop counter not saved (%v); kept in memory", err)
		return
	}
	droppedPending = 0
}

// QuarantineDroppedCount is how many quarantined records were dropped: the oldest ones when the
// quarantine was full, or new ones that could not be written.
func QuarantineDroppedCount() (int, error) {
	spoolV2Mu.Lock()
	defer spoolV2Mu.Unlock()
	return readDroppedLocked() + droppedPending, nil
}

func openWithAny(rec []byte, keys [][]byte) ([]byte, error) {
	err := errors.New("no key")
	for _, k := range keys {
		var plain []byte
		if plain, err = openRecord(rec, k); err == nil {
			return plain, nil
		}
	}
	return nil, err
}

func openEvent(rec, key []byte) (Event, bool) {
	plain, err := openRecord(rec, key)
	if err != nil {
		return Event{}, false
	}
	var ev Event
	if json.Unmarshal(plain, &ev) != nil {
		return Event{}, false
	}
	return ev, true
}

// splitFrames returns the complete records of raw, and any trailing bytes that do not form one
// (a write cut short).
func splitFrames(raw []byte) (frames [][]byte, tail []byte) {
	for len(raw) >= 4 {
		n := binary.BigEndian.Uint32(raw[:4])
		if uint64(n) > uint64(len(raw)-4) {
			break
		}
		frames = append(frames, raw[4:4+n])
		raw = raw[4+n:]
	}
	if len(raw) > 0 {
		tail = raw
	}
	return frames, tail
}

func encodeFrames(recs [][]byte) []byte {
	var b bytes.Buffer
	for _, rec := range recs {
		_ = writeFrame(&b, rec)
	}
	return b.Bytes()
}

func appendFrames(path string, recs [][]byte) error {
	if len(recs) == 0 {
		return nil
	}
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(encodeFrames(recs)); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func replaceSpoolLocked(rest []byte) error {
	if len(rest) == 0 {
		if err := os.Remove(spoolCurrentPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := state.WriteAtomic(spoolCurrentPath(), rest, 0o600); err != nil {
		return fmt.Errorf("rewrite dlp spool: %w", err)
	}
	return nil
}

func writeFrame(w io.Writer, rec []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(rec)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(rec)
	return err
}

func sealRecord(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func openRecord(blob, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, errors.New("record too short")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}
