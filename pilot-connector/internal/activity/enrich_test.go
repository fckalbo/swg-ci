package activity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// AS-5 enrichment, against a fake PC (etw_helpers_test.go). SYNTHETIC paths, SIDs and contents.

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

func newTestEnricher(o *fakeOS) (*enricher, *fakeClock, *time.Duration) {
	e := newEnricher(o)
	clk := &fakeClock{now: t0}
	slept := new(time.Duration)
	e.now = clk.Now
	e.sleep = func(ctx context.Context, d time.Duration) bool {
		if ctx.Err() != nil {
			return false
		}
		*slept += d
		clk.now = clk.now.Add(d)
		return true
	}
	return e, clk, slept
}

func enrichOne(t *testing.T, e *enricher, sid string, nt string) Raw {
	t.Helper()
	r, ok := e.program(context.Background(), slotFor(t, sid, 2, nt, t0), nil)
	if !ok {
		t.Fatalf("%s: dropped", nt)
	}
	return r
}

func TestNTPathsBecomeDOSPaths(t *testing.T) {
	o := newFakeOS(t)
	e, clk, _ := newTestEnricher(o)
	cases := map[string]string{
		`\Device\HarddiskVolume3\Windows\System32\notepad.exe`: `C:\Windows\System32\notepad.exe`,
		`\device\harddiskvolume3\Windows\notepad.exe`:          `C:\Windows\notepad.exe`, // case does not matter
		`\Device\HarddiskVolume12\Tools\tool.exe`:              `D:\Tools\tool.exe`,      // not Volume1 + "2"
		`\Device\Mup\server.example\share\tool.exe`:            `\\server.example\share\tool.exe`,
		`\??\C:\Windows\explorer.exe`:                          `C:\Windows\explorer.exe`,
		`\Device\HarddiskVolume99\x.exe`:                       `\Device\HarddiskVolume99\x.exe`, // unknown: kept
	}
	for nt, want := range cases {
		if got := enrichOne(t, e, sidOne, nt).Program.Path; got != want {
			t.Errorf("%s → %s, want %s", nt, got, want)
		}
	}
	// An unknown device is opened through the global root, so it can still be hashed.
	o.add(`\\?\GLOBALROOT\Device\HarddiskVolume99\y.exe`, &fakeFile{size: 10, content: []byte("synthetic!")})
	if r := enrichOne(t, e, sidOne, `\Device\HarddiskVolume99\y.exe`); r.Program.HashStatus != hashOK {
		t.Fatalf("unmapped device: hash %s", r.Program.HashStatus)
	}
	// A drive plugged in later is found once the map is read again (at most every 10 s).
	o.mu.Lock()
	o.devs[`\Device\HarddiskVolume20`] = "F:"
	o.mu.Unlock()
	before := o.count(&o.devCalls)
	if got := enrichOne(t, e, sidOne, `\Device\HarddiskVolume20\a.exe`).Program.Path; got != `\Device\HarddiskVolume20\a.exe` {
		t.Fatalf("refreshed too early: %s", got)
	}
	if o.count(&o.devCalls) != before {
		t.Fatal("the device map was read again within 10 s")
	}
	clk.now = clk.now.Add(deviceRefreshIn)
	if got := enrichOne(t, e, sidOne, `\Device\HarddiskVolume20\a.exe`).Program.Path; got != `F:\a.exe` {
		t.Fatalf("after the refresh: %s", got)
	}
}

func TestTheProfileFolderAndProgramFilesBecomeVariables(t *testing.T) {
	o := newFakeOS(t)
	o.profiles[sidTwo] = `C:\Users\user.two\`
	e, _, _ := newTestEnricher(o)
	cases := []struct{ sid, nt, want string }{
		{sidOne, `\Device\HarddiskVolume3\Users\user.one\AppData\Local\Example\app.exe`, `%USERPROFILE%\AppData\Local\Example\app.exe`},
		{sidOne, `\Device\HarddiskVolume3\USERS\USER.ONE\app.exe`, `%USERPROFILE%\app.exe`},
		// Another person's folder is not this person's profile.
		{sidOne, `\Device\HarddiskVolume3\Users\user.two\app.exe`, `C:\Users\user.two\app.exe`},
		{sidTwo, `\Device\HarddiskVolume3\Users\user.two\app.exe`, `%USERPROFILE%\app.exe`},
		// A folder that only starts like the profile is not inside it.
		{sidOne, `\Device\HarddiskVolume3\Users\user.one2\app.exe`, `C:\Users\user.one2\app.exe`},
		{sidOne, `\Device\HarddiskVolume3\Program Files\Example\example.exe`, `%PROGRAMFILES%\Example\example.exe`},
		{sidOne, `\Device\HarddiskVolume3\Program Files (x86)\Example\old.exe`, `%PROGRAMFILES(X86)%\Example\old.exe`},
		{sidOne, `\Device\HarddiskVolume3\Program Files Extra\x.exe`, `C:\Program Files Extra\x.exe`},
	}
	for _, c := range cases {
		r := enrichOne(t, e, c.sid, c.nt)
		if r.Program.Path != c.want {
			t.Errorf("%s → %s, want %s", c.nt, r.Program.Path, c.want)
		}
		if r.Program.Name != baseName(c.want) {
			t.Errorf("%s: name %s", c.nt, r.Program.Name)
		}
	}
}

func TestLongPathsAndNamesAreCutToTheSensorsLimits(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	long := `\Device\HarddiskVolume3\` + strings.Repeat("dossier-é\\", 150) + strings.Repeat("é", 300) + ".exe"
	r := enrichOne(t, e, sidOne, long)
	p := r.Program
	if len(p.Path) > MaxPath || len(p.Name) > MaxName || !utf8.ValidString(p.Path) || !utf8.ValidString(p.Name) {
		t.Fatalf("path %d bytes valid %v, name %d bytes valid %v", len(p.Path), utf8.ValidString(p.Path), len(p.Name), utf8.ValidString(p.Name))
	}
	// The sensor's own cut changes nothing more.
	before := *p
	cut(&r)
	if *r.Program != before {
		t.Fatal("the sensor had to cut again")
	}
	// Longer than the ring keeps: shown cut, never hashed (it would be another file).
	huge := `\Device\HarddiskVolume3\` + strings.Repeat(`a\`, 1500) + "x.exe"
	o.add(`C:\`+strings.Repeat(`a\`, 1500)+"x.exe", &fakeFile{size: 1})
	r, ok := e.program(context.Background(), slotFor(t, sidOne, 2, huge, t0), nil)
	if !ok || r.Program.HashStatus != hashUnavailable || o.count(&o.opens) != 0 || len(r.Program.Path) > MaxPath {
		t.Fatalf("truncated: ok %v hash %s opens %d", ok, r.Program.HashStatus, o.count(&o.opens))
	}
}

func TestTheHashIsCachedByPathSizeAndLastWrite(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	content := []byte("synthetic program bytes")
	path := `C:\Windows\System32\example.exe`
	o.add(path, &fakeFile{size: int64(len(content)), mtime: 100, content: content})
	nt := `\Device\HarddiskVolume3\Windows\System32\example.exe`
	sum := sha256.Sum256(content)
	want := hex.EncodeToString(sum[:])

	r1 := enrichOne(t, e, sidOne, nt)
	r2 := enrichOne(t, e, sidOne, nt)
	if r1.Program.SHA256 != want || r2.Program.SHA256 != want || r1.Program.HashStatus != hashOK {
		t.Fatalf("hash %s / %s", r1.Program.SHA256, r2.Program.SHA256)
	}
	if n := o.count(&o.opens); n != 1 {
		t.Fatalf("opened %d times, want 1 (cache hit)", n)
	}
	o.add(path, &fakeFile{size: int64(len(content)), mtime: 200, content: content}) // rewritten
	enrichOne(t, e, sidOne, nt)
	if n := o.count(&o.opens); n != 2 {
		t.Fatalf("a new last-write time did not miss: %d opens", n)
	}
	o.add(path, &fakeFile{size: int64(len(content)) - 1, mtime: 200, content: content[1:]}) // new size
	enrichOne(t, e, sidOne, nt)
	if n := o.count(&o.opens); n != 3 {
		t.Fatalf("a new size did not miss: %d opens", n)
	}
	if r1.Program.Size != int64(len(content)) {
		t.Fatalf("size %d", r1.Program.Size)
	}
}

func TestTheCapsAreTheDesignNumbers(t *testing.T) {
	e := newEnricher(newFakeOS(t))
	if e.capFixed != 256<<20 || e.capRemovable != 64<<20 || e.rate != 16<<20 {
		t.Fatalf("caps %d / %d, rate %d", e.capFixed, e.capRemovable, e.rate)
	}
	if hashCacheBytes+infoCacheBytes > 8<<20 {
		t.Fatal("caches over 8 MiB")
	}
}

// Over the cap: too_large, and not one byte read (the reader fails the test if called).
func TestAFileOverTheCapIsNeverRead(t *testing.T) {
	o := newFakeOS(t)
	o.noRead = true
	e, _, _ := newTestEnricher(o)
	o.add(`C:\big.exe`, &fakeFile{size: 256<<20 + 1})
	r := enrichOne(t, e, sidOne, `\Device\HarddiskVolume3\big.exe`)
	p := r.Program
	if p.HashStatus != hashTooLarge || p.SHA256 != "" || p.Size != 256<<20+1 || p.Signature != sigUnknown {
		t.Fatalf("%+v", p)
	}
	if o.count(&o.opens) != 0 || o.count(&o.reads) != 0 || o.count(&o.sigCalls) != 0 || o.count(&o.verCalls) != 0 {
		t.Fatalf("opens %d reads %d signature %d version %d", o.opens, o.reads, o.sigCalls, o.verCalls)
	}
}

func TestTheRemovableCapIsLower(t *testing.T) {
	o := newFakeOS(t)
	o.noRead = true
	e, _, _ := newTestEnricher(o)
	o.add(`E:\tool.exe`, &fakeFile{size: 64<<20 + 1})
	r := enrichOne(t, e, sidOne, `\Device\HarddiskVolume7\tool.exe`)
	if !r.Program.FromRemovable || r.Program.HashStatus != hashTooLarge || o.count(&o.opens) != 0 {
		t.Fatalf("removable: %+v, opens %d", r.Program, o.count(&o.opens))
	}
	// The same size on a fixed drive is hashed.
	o.noRead = false
	o.add(`C:\tool.exe`, &fakeFile{size: 64<<20 + 1})
	r = enrichOne(t, e, sidOne, `\Device\HarddiskVolume3\tool.exe`)
	if r.Program.FromRemovable || r.Program.HashStatus != hashOK {
		t.Fatalf("fixed: %+v", r.Program)
	}
}

func TestAFileThatGrowsPastTheCapStopsBeingRead(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	e.capFixed = 1 << 20
	o.add(`C:\grow.exe`, &fakeFile{size: 1 << 20}) // the stat says 1 MiB
	o.files[strings.ToLower(`C:\grow.exe`)].content = make([]byte, 3<<20)
	r := enrichOne(t, e, sidOne, `\Device\HarddiskVolume3\grow.exe`)
	if r.Program.HashStatus != hashTooLarge || o.count(&o.reads) > (1<<20)/hashChunk+1 {
		t.Fatalf("hash %s after %d reads", r.Program.HashStatus, o.count(&o.reads))
	}
}

func TestHashingKeepsTo16MiBASecond(t *testing.T) {
	o := newFakeOS(t)
	e, clk, slept := newTestEnricher(o)
	o.add(`C:\mid.exe`, &fakeFile{size: 48 << 20})
	start := clk.now
	if r := enrichOne(t, e, sidOne, `\Device\HarddiskVolume3\mid.exe`); r.Program.HashStatus != hashOK {
		t.Fatal(r.Program.HashStatus)
	}
	if took := clk.now.Sub(start); took < 3*time.Second-time.Millisecond || *slept < 3*time.Second-time.Millisecond {
		t.Fatalf("48 MiB in %v (slept %v): faster than 16 MiB/s", took, *slept)
	}
}

func TestHashingStopsWhenTheSourceStops(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	o.add(`C:\mid.exe`, &fakeFile{size: 8 << 20})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, ok := e.program(ctx, slotFor(t, sidOne, 2, `\Device\HarddiskVolume3\mid.exe`, t0), nil)
	if !ok || r.Program.HashStatus != hashUnavailable || o.count(&o.reads) > 1 {
		t.Fatalf("ok %v hash %s reads %d", ok, r.Program.HashStatus, o.count(&o.reads))
	}
}

func TestTheSignatureIsCachedByHash(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	same := []byte("the same synthetic bytes")
	o.add(`C:\a\copy.exe`, &fakeFile{size: int64(len(same)), content: same})
	o.add(`C:\b\renamed.exe`, &fakeFile{size: int64(len(same)), content: same})
	r1 := enrichOne(t, e, sidOne, `\Device\HarddiskVolume3\a\copy.exe`)
	r2 := enrichOne(t, e, sidOne, `\Device\HarddiskVolume3\b\renamed.exe`)
	if o.count(&o.sigCalls) != 1 || o.count(&o.verCalls) != 1 {
		t.Fatalf("signature read %d times, version %d, want once (same hash)", o.sigCalls, o.verCalls)
	}
	for _, r := range []Raw{r1, r2} {
		p := r.Program
		if p.Signature != sigEmbedded || p.Publisher != "Example Publisher" || p.OriginalName != "Example.exe" {
			t.Fatalf("%+v", p)
		}
	}
	if r2.Program.Name != "renamed.exe" {
		t.Fatalf("name %s", r2.Program.Name) // WN-T06: both names
	}
}

func TestOnlyASignedFileNamesAPublisher(t *testing.T) {
	for sig, wantSig := range map[string]string{
		sigEmbedded: sigEmbedded, sigCatalog: sigCatalog, sigUnsigned: sigUnsigned, sigInvalid: sigInvalid,
		sigUnknown: sigUnknown, "something else": sigUnknown,
	} {
		o := newFakeOS(t)
		o.sig = sig
		e, _, _ := newTestEnricher(o)
		o.add(`C:\x.exe`, &fakeFile{size: 3, content: []byte("abc")})
		p := enrichOne(t, e, sidOne, `\Device\HarddiskVolume3\x.exe`).Program
		wantPub := ""
		if wantSig == sigEmbedded || wantSig == sigCatalog {
			wantPub = "Example Publisher"
		}
		if p.Signature != wantSig || p.Publisher != wantPub {
			t.Errorf("%s: signature %s publisher %q", sig, p.Signature, p.Publisher)
		}
	}
}

func TestTrustResultsMapToTheFiveSignatureValues(t *testing.T) {
	cases := []struct {
		embedded  uint32
		inCatalog bool
		catalog   uint32
		want      string
	}{
		{0, false, 0, sigEmbedded},
		{trustNoSignature, true, 0, sigCatalog},
		{trustNoSignature, false, 0, sigUnsigned},
		{trustNoSignature, true, trustBadDigest, sigInvalid},
		{trustNoSignature, true, 0x800B010A, sigUnknown}, // CERT_E_CHAINING: could be offline
		{trustBadDigest, false, 0, sigInvalid},
		{certRevoked, false, 0, sigInvalid},
		{certUntrustedRoot, false, 0, sigInvalid},
		{trustExplicitDistrust, false, 0, sigInvalid},
		{0x800B010A, false, 0, sigUnknown},
		{0x80092003, false, 0, sigUnknown}, // CRYPT_E_FILE_ERROR
		{trustSubjectFormUnknown, false, 0, sigUnknown},
		{trustSubjectFormUnknown, true, 0, sigCatalog},
	}
	for _, c := range cases {
		if got := signatureOf(c.embedded, c.inCatalog, c.catalog); got != c.want {
			t.Errorf("%#x catalog %v %#x: %s, want %s", c.embedded, c.inCatalog, c.catalog, got, c.want)
		}
	}
}

// AG-T04: service accounts and session 0 are dropped before enrichment, and so is any person
// the sensor does not want: no file is touched.
func TestNoFileIsReadForSomeoneTheSensorDoesNotRecord(t *testing.T) {
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	o.add(`C:\x.exe`, &fakeFile{size: 3, content: []byte("abc")})
	nt := `\Device\HarddiskVolume3\x.exe`
	for _, s := range []*startSlot{slotFor(t, sidLocal, 2, nt, t0), slotFor(t, "S-1-5-80-1-2-3-4-5", 2, nt, t0), slotFor(t, sidOne, 0, nt, t0)} {
		if _, ok := e.program(context.Background(), s, nil); ok {
			t.Fatal("a service account or session 0 was enriched")
		}
	}
	wants := func(session int, sid string) bool { return sid == sidOne }
	if _, ok := e.program(context.Background(), slotFor(t, sidTwo, 2, nt, t0), wants); ok {
		t.Fatal("a person the sensor does not want was enriched")
	}
	if o.count(&o.stats) != 0 || o.count(&o.opens) != 0 {
		t.Fatalf("stats %d opens %d", o.stats, o.opens)
	}
	if _, ok := e.program(context.Background(), slotFor(t, sidOne, 2, nt, t0), wants); !ok {
		t.Fatal("the wanted person was dropped")
	}
}

func TestTheCreateTimeIsTheEventTime(t *testing.T) {
	at := t0.Add(1234 * time.Millisecond)
	o := newFakeOS(t)
	e, _, _ := newTestEnricher(o)
	r, _ := e.program(context.Background(), slotFor(t, sidOne, 2, `\Device\HarddiskVolume3\x.exe`, at), nil)
	if !r.At.Equal(at) || r.Kind != KindProgramStart || r.SessionID != 2 || r.UserSID != sidOne || r.File != nil {
		t.Fatalf("%+v", r)
	}
	if !filetimeToTime(0).IsZero() || !filetimeToTime(-5).IsZero() {
		t.Fatal("an unset create time was not left to the sensor")
	}
}

func TestTheCachesAreBounded(t *testing.T) {
	c := newLRU(100, func(k string, v int) int { return 10 })
	for i := 0; i < 50; i++ {
		c.put(strings.Repeat("k", i+1), i)
	}
	if c.used > 100 || len(c.m) != 10 || c.ll.Len() != 10 {
		t.Fatalf("used %d, %d entries", c.used, len(c.m))
	}
	if _, ok := c.get("k"); ok {
		t.Fatal("the oldest entry was kept")
	}
	if v, ok := c.get(strings.Repeat("k", 50)); !ok || v != 49 {
		t.Fatal("the newest entry was lost")
	}
	big := newLRU(5, func(k string, v int) int { return 10 })
	big.put("x", 1)
	if _, ok := big.get("x"); ok || big.used != 0 {
		t.Fatal("an entry over the whole budget was kept")
	}
}
