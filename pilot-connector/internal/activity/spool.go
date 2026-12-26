package activity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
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
	"sort"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// The activity spool (design §3.6 "Spool", #312): length-prefixed AES-GCM records in its own file,
// sealed with a key derived from the device spool key (never from the device token), capped at
// 10 MiB; unreadable records go to a quarantine capped at 1 MiB. A flush removes only what it sent.

const (
	SpoolFile       = "activity-spool.v1.enc"
	QuarantineFile  = "activity-spool.quarantine"
	DefaultSpoolCap = 10 << 20
	QuarantineCap   = 1 << 20
)

type frame struct {
	raw []byte // the sealed record, as stored
	ev  domain.ActivityEvent
}

func (s *Sensor) path(name string) string { return filepath.Join(s.cfg.Dir, name) }

// key derives the spool's own key from the device spool key, so a record of one spool can never be
// opened as a record of the other.
func (s *Sensor) key() ([]byte, error) {
	if s.cfg.Key == nil {
		return nil, errors.New("activity: no spool key")
	}
	dev, err := s.cfg.Key()
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, dev)
	m.Write([]byte("amastan endpoint activity spool v1"))
	return m.Sum(nil), nil
}

func (s *Sensor) tooOld(occurred string, now time.Time) bool {
	t, err := time.Parse(timeLayout, occurred)
	if err != nil {
		return true
	}
	days := s.policy.RetentionDays
	if days <= 0 {
		days = MaxRetentionDays // no authenticated block in this service run: the retention maximum
	}
	return now.Sub(t) > time.Duration(days)*24*time.Hour
}

// appendLocked spools one closed row: dropped when older than the retention, and the oldest
// program rows (then file rows) dropped when the spool would pass its cap.
func (s *Sensor) appendLocked(ev domain.ActivityEvent, now time.Time) {
	if !s.policy.On {
		return
	}
	if s.tooOld(ev.OccurredAt, now) {
		s.counters.DroppedAge++
		return
	}
	key, err := s.key()
	if err != nil {
		log.Printf("swg-agent activity: spool key: %v; row not kept", err)
		return
	}
	plain, err := json.Marshal(ev)
	if err != nil {
		return
	}
	sealed, err := seal(plain, key)
	if err != nil {
		log.Printf("swg-agent activity: seal: %v", err)
		return
	}
	need := int64(4 + len(sealed))
	if st, err := os.Stat(s.path(SpoolFile)); err == nil && st.Size()+need > s.cfg.SpoolCap {
		if err := s.trimLocked(need); err != nil {
			log.Printf("swg-agent activity: trim spool: %v", err)
			return
		}
	}
	if need > s.cfg.SpoolCap {
		s.counters.DroppedFull++
		return
	}
	if err := os.MkdirAll(s.cfg.Dir, 0o700); err != nil {
		log.Printf("swg-agent activity: %v", err)
		return
	}
	f, err := os.OpenFile(s.path(SpoolFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		log.Printf("swg-agent activity: open spool: %v", err)
		return
	}
	_, werr := f.Write(encode([][]byte{sealed}))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		log.Printf("swg-agent activity: write spool: %v", werr)
	}
}

// trimLocked drops the oldest program rows, then the oldest file rows, until need bytes fit.
func (s *Sensor) trimLocked(need int64) error {
	frames, err := s.loadLocked()
	if err != nil {
		return err
	}
	size := int64(0)
	for _, f := range frames {
		size += int64(4 + len(f.raw))
	}
	order := make([]int, len(frames))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		pa, pb := frames[order[a]].ev.Program != nil, frames[order[b]].ev.Program != nil
		if pa != pb {
			return pa
		}
		return frames[order[a]].ev.OccurredAt < frames[order[b]].ev.OccurredAt
	})
	drop := map[int]bool{}
	for _, i := range order {
		if size+need <= s.cfg.SpoolCap {
			break
		}
		drop[i] = true
		size -= int64(4 + len(frames[i].raw))
		s.counters.DroppedFull++
	}
	var keep [][]byte
	for i, f := range frames {
		if !drop[i] {
			keep = append(keep, f.raw)
		}
	}
	return s.rewriteLocked(keep)
}

// loadLocked reads the spool. Records that cannot be opened go to the quarantine and leave the spool.
func (s *Sensor) loadLocked() ([]frame, error) {
	raw, err := os.ReadFile(s.path(SpoolFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := s.key()
	if err != nil {
		return nil, err
	}
	recs, tail := split(raw)
	var out []frame
	var bad [][]byte
	for _, rec := range recs {
		plain, err := open(rec, key)
		var ev domain.ActivityEvent
		if err == nil {
			err = json.Unmarshal(plain, &ev)
		}
		if err != nil {
			bad = append(bad, rec)
			continue
		}
		out = append(out, frame{raw: rec, ev: ev})
	}
	if len(tail) > 0 {
		bad = append(bad, tail)
	}
	if len(bad) > 0 {
		s.quarantineLocked(bad)
		keep := make([][]byte, 0, len(out))
		for _, f := range out {
			keep = append(keep, f.raw)
		}
		if err := s.rewriteLocked(keep); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// quarantineLocked keeps unreadable records, as found, the newest within 1 MiB.
func (s *Sensor) quarantineLocked(recs [][]byte) {
	prev, _ := os.ReadFile(s.path(QuarantineFile))
	old, _ := split(prev)
	all := append(old, recs...)
	size := 0
	for _, r := range all {
		size += 4 + len(r)
	}
	for len(all) > 0 && size > QuarantineCap {
		size -= 4 + len(all[0])
		all = all[1:]
	}
	if err := writeAtomic(s.path(QuarantineFile), encode(all)); err != nil {
		log.Printf("swg-agent activity: quarantine: %v", err)
	}
}

// commitLocked removes the sent rows; rows spooled while the batch was in flight stay.
func (s *Sensor) commitLocked(sent map[string]bool) error {
	frames, err := s.loadLocked()
	if err != nil {
		return err
	}
	var keep [][]byte
	for _, f := range frames {
		if !sent[f.ev.EventID] {
			keep = append(keep, f.raw)
		}
	}
	return s.rewriteLocked(keep)
}

func (s *Sensor) rewriteLocked(recs [][]byte) error {
	if len(recs) == 0 {
		if err := os.Remove(s.path(SpoolFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeAtomic(s.path(SpoolFile), encode(recs))
}

// deleteSpoolLocked removes the spool and the quarantine (off) and returns how many records they
// held. It opens nothing and creates nothing.
func (s *Sensor) deleteSpoolLocked() int {
	n := 0
	for _, name := range []string{SpoolFile, QuarantineFile} {
		raw, err := os.ReadFile(s.path(name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		recs, _ := split(raw)
		n += len(recs)
		if err := os.Remove(s.path(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("swg-agent activity: delete %s: %v", name, err)
		}
	}
	return n
}

func writeAtomic(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".activity-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("activity spool: %w", err)
	}
	return nil
}

func split(raw []byte) (recs [][]byte, tail []byte) {
	for len(raw) >= 4 {
		n := binary.BigEndian.Uint32(raw[:4])
		if uint64(n) > uint64(len(raw)-4) {
			break
		}
		recs = append(recs, raw[4:4+n])
		raw = raw[4+n:]
	}
	if len(raw) > 0 {
		tail = raw
	}
	return recs, tail
}

func encode(recs [][]byte) []byte {
	var b bytes.Buffer
	for _, r := range recs {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(r)))
		b.Write(hdr[:])
		b.Write(r)
	}
	return b.Bytes()
}

func seal(plain, key []byte) ([]byte, error) {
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

func open(blob, key []byte) ([]byte, error) {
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
	return gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], nil)
}
