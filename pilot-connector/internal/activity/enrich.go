package activity

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Enrichment of a program start (design §3.1), after the ring, on one low-priority worker: the
// DOS path, the profile folder and Program Files shown as variables, SHA-256, the signature and
// the PE OriginalFilename. File metadata and the file's bytes for the hash only; never its content
// otherwise. The OS answers come through enrichOS (Windows: enrich_windows.go).

const (
	hashCapFixed     = 256 << 20 // no hash above: hash_status too_large, zero bytes read
	hashCapRemovable = 64 << 20  // the same on a removable drive
	hashRate         = 16 << 20  // bytes per second, one file at a time
	hashChunk        = 256 << 10
	// Caches: 4 MiB of hashes by (path, size, last-write time), 2 MiB of signatures and version
	// names by hash, 64 profile folders. Under the 8 MiB of design §3.11.
	hashCacheBytes  = 4 << 20
	infoCacheBytes  = 2 << 20
	maxProfiles     = 64
	deviceRefreshIn = 10 * time.Second
)

const (
	hashOK          = "ok"
	hashTooLarge    = "too_large"
	hashUnavailable = "unavailable"

	sigEmbedded = "embedded"
	sigCatalog  = "catalog"
	sigUnsigned = "unsigned"
	sigInvalid  = "invalid"
	sigUnknown  = "unknown"
)

var errTooLarge = errors.New("activity: file over the hash cap")

// errProcessGone: the process of an event has already exited (or its PID is another process now).
var errProcessGone = errors.New("activity: the process has already exited")

// startOutcome is what the worker does with a ring slot.
type startOutcome int

const (
	startDropped startOutcome = iota // not a person the sensor records: nothing kept, nothing counted
	startKept                        // handed to the sensor
	startLost                        // a person's start that could not be read: counted in etw_lost
)

// enrichOS is what the worker asks the PC.
type enrichOS interface {
	// devices maps NT device names to drives (`\Device\HarddiskVolume3` → `C:`).
	devices() map[string]string
	// removable says whether a drive ("E:") is a removable drive.
	removable(drive string) bool
	// profileDir is the profile folder of the user with this SID in this session, or "".
	profileDir(sessionID uint32, sid string) string
	// programFiles lists the Program Files folders and the variable shown instead of each.
	programFiles() []folderVar
	stat(path string) (size, mtime int64, err error)
	open(path string) (io.ReadCloser, error)
	// signature is one of embedded, catalog, unsigned, invalid, unknown, and the signer.
	signature(path string) (sig, publisher string)
	// originalName is the PE version resource's OriginalFilename, or "".
	originalName(path string) string
	// processUser opens the process once (query-limited) and gives its token user's SID, when
	// its create time is created (FILETIME; 0: not checked). errProcessGone, or another error,
	// when it has exited or its token cannot be read.
	processUser(pid uint32, created int64) (string, error)
}

type folderVar struct{ dir, name string }

type hashKey struct {
	path        string
	size, mtime int64
}

type fileInfo struct{ sig, publisher, original string }

type enricher struct {
	os    enrichOS
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) bool

	capFixed, capRemovable, rate int64

	mu        sync.Mutex // one file at a time, even across a stop and a start
	devs      map[string]string
	devsAt    time.Time
	removable map[string]bool
	profiles  map[string]string
	pf        []folderVar
	pfRead    bool
	hashes    *lru[hashKey, string]
	infos     *lru[string, fileInfo]
	buf       []byte
}

func newEnricher(o enrichOS) *enricher {
	return &enricher{
		os: o, now: time.Now, sleep: sleepCtx,
		capFixed: hashCapFixed, capRemovable: hashCapRemovable, rate: hashRate,
		hashes: newLRU(hashCacheBytes, func(k hashKey, v string) int { return len(k.path) + len(v) + 64 }),
		infos:  newLRU(infoCacheBytes, func(k string, v fileInfo) int { return len(k) + len(v.sig) + len(v.publisher) + len(v.original) + 64 }),
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// program is programFor without the session check: a start with a service SID is dropped.
func (e *enricher) program(ctx context.Context, s *startSlot, wants func(sessionID int, sid string) bool) (Raw, bool) {
	r, out := e.programFor(ctx, s, wants, nil)
	return r, out == startKept
}

// programFor turns a ring slot into a program-start event. Nothing is read before the sensor says
// it records the person (wants), or, for a start whose event carries a service SID, the session
// (recorded).
//
// Elevated starts: "Run as administrator" (and runas) are created by a service, so the event's SID
// is the creator's, S-1-5-18. In a session the sensor records, the new process is opened once and
// its token user is the start's user; a service token user is dropped as before. A process
// already gone, or a token that cannot be read, is startLost: never recorded as SYSTEM, never
// dropped unseen.
func (e *enricher) programFor(ctx context.Context, s *startSlot, wants func(sessionID int, sid string) bool, recorded func(sessionID int) bool) (Raw, startOutcome) {
	sid, err := sidString(s.sid[:s.sidLen])
	if err != nil {
		return Raw{}, startDropped
	}
	session := int(s.session)
	if session <= 0 {
		return Raw{}, startDropped
	}
	if serviceSID(sid) {
		if recorded == nil || !recorded(session) {
			return Raw{}, startDropped
		}
		user, err := e.os.processUser(s.pid, s.created)
		if err != nil {
			return Raw{}, startLost
		}
		if serviceSID(user) {
			return Raw{}, startDropped
		}
		sid = user
	}
	if wants != nil && !wants(session, sid) {
		return Raw{}, startDropped
	}
	nt := string(utf16.Decode(s.path[:s.pathLen]))

	e.mu.Lock()
	defer e.mu.Unlock()
	display, drive, ok := e.dosPath(nt)
	open := display
	if !ok {
		display, open = nt, `\\?\GLOBALROOT`+nt
	}
	display = e.shorten(display, s.session, sid)
	p := &domain.ActivityProgram{
		Name:       clipUTF8(baseName(display), MaxName),
		Path:       clipUTF8(display, MaxPath),
		HashStatus: hashUnavailable,
		Signature:  sigUnknown,
	}
	p.FromRemovable = drive != "" && e.isRemovable(drive)
	if !s.truncated {
		e.fill(ctx, p, open)
	}
	return Raw{Kind: KindProgramStart, At: filetimeToTime(s.created), SessionID: session, UserSID: sid, Program: p}, startKept
}

// dosPath maps an NT image path to a DOS path, and gives its drive.
func (e *enricher) dosPath(nt string) (path, drive string, ok bool) {
	switch {
	case strings.HasPrefix(nt, `\??\`):
		rest := nt[4:]
		if len(rest) >= 2 && rest[1] == ':' {
			return rest, strings.ToUpper(rest[:2]), true
		}
		return "", "", false
	case hasDirPrefix(nt, `\Device\Mup`):
		return `\` + nt[len(`\Device\Mup`):], "", true
	}
	if dev, drv := e.device(nt); dev != "" {
		return drv + nt[len(dev):], drv, true
	}
	if e.devs != nil && e.now().Sub(e.devsAt) >= deviceRefreshIn {
		e.devs = nil // an unknown device (a drive just plugged in): read the map again
		if dev, drv := e.device(nt); dev != "" {
			return drv + nt[len(dev):], drv, true
		}
	}
	return "", "", false
}

func (e *enricher) device(nt string) (dev, drive string) {
	if e.devs == nil {
		e.devs, e.devsAt, e.removable = map[string]string{}, e.now(), map[string]bool{}
		for d, drv := range e.os.devices() {
			e.devs[strings.TrimRight(d, `\`)] = strings.ToUpper(drv)
		}
	}
	for d, drv := range e.devs {
		if len(d) > len(dev) && hasDirPrefix(nt, d) {
			dev, drive = d, drv
		}
	}
	return dev, drive
}

func (e *enricher) isRemovable(drive string) bool {
	if r, ok := e.removable[drive]; ok {
		return r
	}
	if e.removable == nil {
		e.removable = map[string]bool{}
	}
	r := e.os.removable(drive)
	e.removable[drive] = r
	return r
}

// shorten shows the user's profile folder as %USERPROFILE% and Program Files as %PROGRAMFILES%.
func (e *enricher) shorten(path string, session uint32, sid string) string {
	if dir := e.profile(session, sid); dir != "" && hasDirPrefix(path, dir) {
		return "%USERPROFILE%" + path[len(dir):]
	}
	if !e.pfRead {
		e.pf, e.pfRead = e.os.programFiles(), true
	}
	for _, f := range e.pf {
		if dir := strings.TrimRight(f.dir, `\`); dir != "" && hasDirPrefix(path, dir) {
			return f.name + path[len(dir):]
		}
	}
	return path
}

func (e *enricher) profile(session uint32, sid string) string {
	key := strings.ToUpper(sid)
	if dir, ok := e.profiles[key]; ok {
		return dir
	}
	if e.profiles == nil || len(e.profiles) >= maxProfiles {
		e.profiles = map[string]string{}
	}
	dir := strings.TrimRight(e.os.profileDir(session, sid), `\`)
	e.profiles[key] = dir
	return dir
}

// fill reads the size, then the hash, signature and version name, within the caps.
func (e *enricher) fill(ctx context.Context, p *domain.ActivityProgram, path string) {
	size, mtime, err := e.os.stat(path)
	if err != nil {
		return
	}
	p.Size = size
	limit := e.capFixed
	if p.FromRemovable {
		limit = e.capRemovable
	}
	if size > limit {
		// Over the cap: not opened, so zero bytes read, and no signature or version read either.
		p.HashStatus = hashTooLarge
		return
	}
	key := hashKey{strings.ToLower(path), size, mtime}
	sha, ok := e.hashes.get(key)
	if !ok {
		sha, err = e.hashFile(ctx, path, limit)
		if errors.Is(err, errTooLarge) {
			p.HashStatus = hashTooLarge // it grew after the size was read
			return
		}
		if err != nil {
			return
		}
		e.hashes.put(key, sha)
	}
	p.SHA256, p.HashStatus = sha, hashOK
	info, ok := e.infos.get(sha)
	if !ok {
		info.sig, info.publisher = e.os.signature(path)
		info.original = e.os.originalName(path)
		e.infos.put(sha, info)
	}
	p.Signature = info.sig
	switch info.sig {
	case sigEmbedded, sigCatalog:
		p.Publisher = info.publisher
	case sigUnsigned, sigInvalid:
	default:
		p.Signature = sigUnknown
	}
	p.OriginalName = clipUTF8(info.original, MaxName)
}

// hashFile is SHA-256 at most e.rate bytes a second, stopped by ctx, and never past limit bytes.
func (e *enricher) hashFile(ctx context.Context, path string, limit int64) (string, error) {
	f, err := e.os.open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if e.buf == nil {
		e.buf = make([]byte, hashChunk)
	}
	h := sha256.New()
	start := e.now()
	var read int64
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, rerr := f.Read(e.buf)
		if n > 0 {
			read += int64(n)
			if read > limit {
				return "", errTooLarge
			}
			h.Write(e.buf[:n])
			want := time.Duration(read * int64(time.Second) / e.rate)
			if el := e.now().Sub(start); el < want && !e.sleep(ctx, want-el) {
				return "", ctx.Err()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// WinVerifyTrust results that the signature check maps (winerror.h).
const (
	trustNoSignature        = 0x800B0100 // TRUST_E_NOSIGNATURE
	trustSubjectFormUnknown = 0x800B0003 // TRUST_E_SUBJECT_FORM_UNKNOWN
	trustProviderUnknown    = 0x800B0001 // TRUST_E_PROVIDER_UNKNOWN
	trustBadDigest          = 0x80096010 // TRUST_E_BAD_DIGEST
	trustCertSignature      = 0x80096004 // TRUST_E_CERT_SIGNATURE
	trustExplicitDistrust   = 0x800B0111 // TRUST_E_EXPLICIT_DISTRUST
	certExpired             = 0x800B0101 // CERT_E_EXPIRED
	certUntrustedRoot       = 0x800B0109 // CERT_E_UNTRUSTEDROOT
	certRevoked             = 0x800B010C // CERT_E_REVOKED
	certUntrustedTestRoot   = 0x800B010D // CERT_E_UNTRUSTEDTESTROOT
)

// signatureOf maps the embedded check, and the catalog check when the file has no embedded
// signature, to embedded, catalog, unsigned, invalid or unknown. A result that could come from
// not going to the network (a chain that could not be built, anything unexpected) is unknown,
// never invalid.
func signatureOf(embedded uint32, inCatalog bool, catalog uint32) string {
	if embedded == 0 {
		return sigEmbedded
	}
	if badSignature(embedded) {
		return sigInvalid
	}
	switch embedded {
	case trustNoSignature, trustSubjectFormUnknown, trustProviderUnknown:
	default:
		return sigUnknown
	}
	switch {
	case inCatalog && catalog == 0:
		return sigCatalog
	case inCatalog && badSignature(catalog):
		return sigInvalid
	case inCatalog:
		return sigUnknown
	case embedded == trustNoSignature:
		return sigUnsigned
	}
	return sigUnknown
}

func badSignature(code uint32) bool {
	switch code {
	case trustBadDigest, trustCertSignature, trustExplicitDistrust, certExpired, certUntrustedRoot, certRevoked, certUntrustedTestRoot:
		return true
	}
	return false
}

// hasDirPrefix: path is inside dir (case-insensitive, at a path separator).
func hasDirPrefix(path, dir string) bool {
	return len(path) > len(dir) && strings.EqualFold(path[:len(dir)], dir) && path[len(dir)] == '\\'
}

func baseName(path string) string {
	if i := strings.LastIndexAny(path, `\/`); i >= 0 {
		return path[i+1:]
	}
	return path
}

// clipUTF8 cuts s to at most n bytes at a character boundary.
func clipUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// filetimeEpoch is 1970-01-01 in FILETIME units (100 ns since 1601).
const filetimeEpoch = 116444736000000000

func filetimeToTime(ft int64) time.Time {
	if ft <= filetimeEpoch || ft > filetimeEpoch+(1<<62)/100 {
		return time.Time{} // unset: the sensor stamps it on arrival
	}
	return time.Unix(0, (ft-filetimeEpoch)*100).UTC()
}

// lru is a cache bounded by an estimate of its bytes.
type lru[K comparable, V any] struct {
	max, used int
	cost      func(K, V) int
	ll        *list.List
	m         map[K]*list.Element
}

type lruEntry[K comparable, V any] struct {
	k K
	v V
	c int
}

func newLRU[K comparable, V any](max int, cost func(K, V) int) *lru[K, V] {
	return &lru[K, V]{max: max, cost: cost, ll: list.New(), m: map[K]*list.Element{}}
}

func (c *lru[K, V]) get(k K) (V, bool) {
	if el, ok := c.m[k]; ok {
		c.ll.MoveToFront(el)
		return el.Value.(*lruEntry[K, V]).v, true
	}
	var zero V
	return zero, false
}

func (c *lru[K, V]) put(k K, v V) {
	if el, ok := c.m[k]; ok {
		c.used -= el.Value.(*lruEntry[K, V]).c
		c.ll.Remove(el)
		delete(c.m, k)
	}
	en := &lruEntry[K, V]{k: k, v: v, c: c.cost(k, v)}
	if en.c > c.max {
		return
	}
	c.m[k] = c.ll.PushFront(en)
	c.used += en.c
	for c.used > c.max {
		old := c.ll.Back()
		oe := old.Value.(*lruEntry[K, V])
		c.ll.Remove(old)
		delete(c.m, oe.k)
		c.used -= oe.c
	}
}
