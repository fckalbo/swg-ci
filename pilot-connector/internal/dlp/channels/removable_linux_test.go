//go:build linux

package channels

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7-LINUX L5 item 1: removable drives. Fake D-Bus (busctl's JSON of udisks2), fake mountinfo and
// sysfs; inotify is the real one on a temporary folder. Same events as Windows: mount, one write
// per file written, unmount. Nothing is blocked.

func v(typ string, data any) map[string]any { return map[string]any{"type": typ, "data": data} }

func ay(s string) []int {
	out := make([]int, 0, len(s)+1)
	for _, c := range []byte(s) {
		out = append(out, int(c))
	}
	return append(out, 0)
}

func aay(paths ...string) [][]int {
	out := [][]int{}
	for _, p := range paths {
		out = append(out, ay(p))
	}
	return out
}

func fsObj(drive, label string, mps ...string) map[string]any {
	return map[string]any{
		ifaceBlock: map[string]any{
			"Drive": v("o", drive), "IdLabel": v("s", label), "HintSystem": v("b", false),
			"Device": v("ay", ay("/dev/x")),
		},
		ifaceFilesystem: map[string]any{"MountPoints": v("aay", aay(mps...))},
	}
}

func driveObj(removable, mediaRemovable, optical bool, bus string, compat ...string) map[string]any {
	if compat == nil {
		compat = []string{}
	}
	return map[string]any{ifaceDrive: map[string]any{
		"Removable": v("b", removable), "MediaRemovable": v("b", mediaRemovable), "Optical": v("b", optical),
		"ConnectionBus": v("s", bus), "MediaCompatibility": v("as", compat), "Ejectable": v("b", removable),
	}}
}

func udisksJSON(t *testing.T, objs map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": "a{oa{sa{sv}}}", "data": []any{objs}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const ud = "/org/freedesktop/UDisks2/"

func TestUdisksFindsUSBAndOpticalButNotTheSystemDisk(t *testing.T) {
	raw := udisksJSON(t, map[string]any{
		ud + "drives/Samsung_SSD":           driveObj(false, false, false, ""),
		ud + "drives/Kingston_DataTraveler": driveObj(true, true, false, "usb"),
		ud + "drives/WD_Passport":           driveObj(false, false, false, "usb"), // a USB hard disk
		ud + "drives/SD_reader":             driveObj(false, false, false, "sdio"),
		ud + "drives/HL_DVD":                driveObj(true, true, true, "", "optical_dvd"),
		ud + "block_devices/nvme0n1p2":      fsObj(ud+"drives/Samsung_SSD", "", "/"),
		ud + "block_devices/loop3":          fsObj("/", "", "/snap/core22/1122"),
		ud + "block_devices/sdb1":           fsObj(ud+"drives/Kingston_DataTraveler", "KINGSTON", "/media/alice/KINGSTON"),
		ud + "block_devices/sdc1":           fsObj(ud+"drives/WD_Passport", "", "/media/alice/My Passport"),
		ud + "block_devices/sdc2":           fsObj(ud+"drives/WD_Passport", "SPARE"), // not mounted
		ud + "block_devices/mmcblk0p1":      fsObj(ud+"drives/SD_reader", "CAM", "/run/media/bob/CAM"),
		ud + "block_devices/sr0":            fsObj(ud+"drives/HL_DVD", "BACKUP_2026", "/media/alice/BACKUP_2026"),
		ud + "block_devices/sdd1":           fsObj(ud+"drives/missing", "X", "/mnt/x"), // drive not listed
		ud + "Manager":                      map[string]any{"org.freedesktop.UDisks2.Manager": map[string]any{}},
	})
	got, err := parseUdisks(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := []removableMount{
		{MountPoint: "/media/alice/BACKUP_2026", DestClass: domain.DestBurn, Label: "BACKUP_2026", User: "alice"},
		{MountPoint: "/media/alice/KINGSTON", DestClass: domain.DestUSB, Label: "KINGSTON", User: "alice"},
		{MountPoint: "/media/alice/My Passport", DestClass: domain.DestUSB, Label: "My Passport", User: "alice"},
		{MountPoint: "/run/media/bob/CAM", DestClass: domain.DestUSB, Label: "CAM", User: "bob"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mounts\n got %+v\nwant %+v", got, want)
	}
}

func TestUdisksAnswerThatIsNotObjectsIsAnError(t *testing.T) {
	for _, raw := range []string{"", "not json", `{"type":"s","data":["x"]}`, `{"type":"a{oa{sa{sv}}}","data":[]}`} {
		if _, err := parseUdisks([]byte(raw)); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestReadMonitorKicksOnUdisksChangesOnly(t *testing.T) {
	stream := strings.Join([]string{
		`{"type":"method_call","member":"GetManagedObjects","path":"/org/freedesktop/UDisks2"}`,
		`{"type":"signal","interface":"org.freedesktop.DBus.Properties","member":"PropertiesChanged","path":"/org/freedesktop/UDisks2/block_devices/sdb1"}`,
		`garbage`,
		`{"type":"signal","interface":"org.freedesktop.DBus.ObjectManager","member":"InterfacesAdded"}`,
		`{"type":"signal","interface":"org.freedesktop.DBus.ObjectManager","member":"InterfacesRemoved"}`,
		`{"type":"signal","interface":"org.freedesktop.UDisks2.Job","member":"Completed"}`,
	}, "\n")
	n := 0
	err := readMonitor(strings.NewReader(stream), func() { n++ })
	if n != 3 {
		t.Fatalf("kicks %d, want 3", n)
	}
	if err == nil {
		t.Fatal("the end of the monitor's output must be an error (the caller falls back), not a silent stop")
	}
}

// fakeSys builds a sysfs with /sys/dev/block links to real-looking device folders.
func fakeSys(t *testing.T) string {
	t.Helper()
	sys := t.TempDir()
	dev := func(majmin, diskPath, part string, removable string, extra map[string]string) {
		disk := filepath.Join(sys, "devices", diskPath)
		target := disk
		if part != "" {
			target = filepath.Join(disk, part)
			if err := os.MkdirAll(target, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(target, "partition"), []byte("1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(disk, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(disk, "removable"), []byte(removable+"\n"), 0o644)
		for p, s := range extra {
			_ = os.MkdirAll(filepath.Dir(filepath.Join(disk, p)), 0o755)
			_ = os.WriteFile(filepath.Join(disk, p), []byte(s+"\n"), 0o644)
		}
		link := filepath.Join(sys, "dev", "block", majmin)
		_ = os.MkdirAll(filepath.Dir(link), 0o755)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	dev("259:2", "pci0000:00/0000:00:1d.0/nvme/nvme0/nvme0n1", "nvme0n1p2", "0", nil)
	dev("8:17", "pci0000:00/0000:00:17.0/ata2/host1/target1:0:0/1:0:0:0/block/sdb", "sdb1", "1", nil) // card reader
	dev("8:33", "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0/block/sdc", "sdc1", "0", nil)
	dev("11:0", "pci0000:00/0000:00:17.0/ata3/host2/target2:0:0/2:0:0:0/block/sr0", "", "1", nil)
	dev("179:1", "platform/fe320000.mmc/mmc_host/mmc0/mmc0:aaaa/block/mmcblk0", "mmcblk0p1", "0", map[string]string{"device/type": "SD"})
	dev("179:257", "platform/fe330000.mmc/mmc_host/mmc1/mmc1:0001/block/mmcblk1", "mmcblk1p1", "0", map[string]string{"device/type": "MMC"})
	dev("7:0", "virtual/block/loop0", "", "0", nil)
	return sys
}

const fakeMountinfo = `22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
90 22 8:17 / /media/bob/MY\040STICK rw,nosuid,nodev shared:50 - vfat /dev/sdb1 rw,uid=1000
91 22 8:33 / /media/bob/BACKUP rw,nosuid shared:51 - ext4 /dev/sdc1 rw
92 22 11:0 / /media/bob/DVD ro,nosuid shared:52 - iso9660 /dev/sr0 ro
93 22 179:1 / /media/bob/SD rw shared:53 - exfat /dev/mmcblk0p1 rw
94 22 179:257 / /data rw shared:54 - ext4 /dev/mmcblk1p1 rw
95 22 7:0 / /snap/core22/1122 ro shared:55 - squashfs /dev/loop0 ro
96 22 0:50 / /run/user/1000 rw,nosuid shared:56 - tmpfs tmpfs rw
97 22 8:17 / /media/bob/MY\040STICK rw - vfat /dev/sdb1 rw
98 22 8:99 / /mnt/gone rw - ext4 /dev/sdz1 rw
`

func TestMountinfoAndSysfsFindRemovableDrivesWithoutUdisks(t *testing.T) {
	got, err := parseMountinfo([]byte(fakeMountinfo), fakeSys(t))
	if err != nil {
		t.Fatal(err)
	}
	want := []removableMount{
		{MountPoint: "/media/bob/MY STICK", DestClass: domain.DestUSB, Label: "MY STICK", User: "bob"},
		{MountPoint: "/media/bob/BACKUP", DestClass: domain.DestUSB, Label: "BACKUP", User: "bob"},
		{MountPoint: "/media/bob/DVD", DestClass: domain.DestBurn, Label: "DVD", User: "bob"},
		{MountPoint: "/media/bob/SD", DestClass: domain.DestUSB, Label: "SD", User: "bob"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mounts\n got %+v\nwant %+v", got, want)
	}
	if _, err := parseMountinfo(nil, fakeSys(t)); err == nil {
		t.Fatal("an empty mount table must be an error, not 'no removable drive'")
	}
}

// --- the watcher, end to end on fakes and a real inotify ---

type fakeMounts struct {
	mu     sync.Mutex
	mounts []removableMount
	err    error
}

func (f *fakeMounts) set(m []removableMount, err error) {
	f.mu.Lock()
	f.mounts, f.err = m, err
	f.mu.Unlock()
}

func (f *fakeMounts) list(context.Context) ([]removableMount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]removableMount(nil), f.mounts...), f.err
}

type evSink struct{ ch chan dlp.Event }

func newSink() *evSink { return &evSink{ch: make(chan dlp.Event, 64)} }

func (s *evSink) on(ev dlp.Event) { s.ch <- ev }

func (s *evSink) next(t *testing.T, what string) dlp.Event {
	t.Helper()
	select {
	case ev := <-s.ch:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatalf("no event: %s", what)
	}
	return dlp.Event{}
}

func (s *evSink) none(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case ev := <-s.ch:
		t.Fatalf("unexpected event %+v", ev)
	case <-time.After(d):
	}
}

func testWatcher(t *testing.T, sink *evSink, ud, mi *fakeMounts) (*RemovableWatcher, chan func()) {
	t.Helper()
	ResetStatus()
	old := interactiveFor
	interactiveFor = func() string { return "seat-user" }
	t.Cleanup(func() { interactiveFor = old })
	w := NewRemovableWatcher(sink.on)
	w.listUdisks = ud.list
	w.listMountinfo = func() ([]removableMount, error) { return mi.list(context.Background()) }
	kicks := make(chan func(), 1)
	w.monitor = func(ctx context.Context, kick func()) error {
		kicks <- kick
		<-ctx.Done()
		return ctx.Err()
	}
	w.debounce = 10 * time.Millisecond
	w.rescanEvery = time.Hour
	w.pollFiles = func(context.Context, string, string, string, func(dlp.Event)) {
		t.Error("polling used while inotify works")
	}
	return w, kicks
}

func TestRemovableMountCopyUnmountAreTheWindowsEvents(t *testing.T) {
	sink := newSink()
	stick := t.TempDir()
	ud := &fakeMounts{}
	w, kicks := testWatcher(t, sink, ud, &fakeMounts{err: errors.New("unused")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	kick := <-kicks
	sink.none(t, 100*time.Millisecond)
	if Status(ChannelRemovable) != StatusOn {
		t.Fatalf("status %q after a good look", Status(ChannelRemovable))
	}

	ud.set([]removableMount{{MountPoint: stick, DestClass: domain.DestUSB, Label: "KINGSTON"}}, nil)
	kick()
	ev := sink.next(t, "mount")
	if ev.Action != "mount" || ev.Path != stick || ev.DestClass != domain.DestUSB || ev.DestLabel != "KINGSTON" ||
		ev.LocalUser != "seat-user" || !strings.HasPrefix(ev.CorrelationID, "ep-") || ev.OccurredAt == "" {
		t.Fatalf("mount event %+v", ev)
	}
	time.Sleep(200 * time.Millisecond) // the watch is being set up

	secret := "notes\nAKIAABCDEFGHIJKLMNOP\n"
	f := filepath.Join(stick, "keys.txt")
	if err := os.WriteFile(f, []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	ev = sink.next(t, "file written")
	if ev.Action != "write" || ev.Path != f || ev.FileName != "keys.txt" || ev.DestClass != domain.DestUSB ||
		ev.DestLabel != "KINGSTON" || ev.FileSize != int64(len(secret)) || len(ev.FileHash) != 64 ||
		ev.ContentHit != "aws_key" || ev.Label != "Restricted" || ev.LocalUser != "seat-user" {
		t.Fatalf("write event %+v", ev)
	}

	// A folder copied in: the files written into it are seen too.
	sub := filepath.Join(stick, "export", "q4")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(sub, "payroll.csv"), []byte("a,b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ev = sink.next(t, "file in a new folder")
	if ev.FileName != "payroll.csv" || ev.Action != "write" {
		t.Fatalf("event %+v", ev)
	}

	// The file is only read: still there, same bytes.
	if b, err := os.ReadFile(f); err != nil || string(b) != secret {
		t.Fatalf("the file was touched: %v", err)
	}

	ud.set(nil, nil)
	kick()
	ev = sink.next(t, "unmount")
	if ev.Action != "unmount" || ev.Path != stick || ev.DestLabel != "KINGSTON" || ev.DestClass != domain.DestUSB {
		t.Fatalf("unmount event %+v", ev)
	}
	sink.none(t, 200*time.Millisecond)
}

func TestRemovableUsesMountinfoWhenUdisksIsAbsentAndFailsWhenNeitherAnswers(t *testing.T) {
	sink := newSink()
	stick := t.TempDir()
	mi := &fakeMounts{mounts: []removableMount{{MountPoint: stick, DestClass: domain.DestBurn, Label: "DVD", User: "bob"}}}
	w, _ := testWatcher(t, sink, &fakeMounts{err: errors.New("busctl: no such service")}, mi)
	w.reconcile(context.Background())
	ev := sink.next(t, "mount from mountinfo")
	if ev.Action != "mount" || ev.DestClass != domain.DestBurn || ev.LocalUser != "bob" {
		t.Fatalf("event %+v", ev)
	}
	if Status(ChannelRemovable) != StatusOn {
		t.Fatalf("status %q", Status(ChannelRemovable))
	}

	mi.set(nil, errors.New("permission denied"))
	w.reconcile(context.Background())
	if got := Status(ChannelRemovable); got != "error_no_mount_table" {
		t.Fatalf("neither source answers, status %q", got)
	}
	sink.none(t, 100*time.Millisecond) // no unmount invented from a failed look
	w.stopAll()
}

func TestRemovableWatchesMountinfoWhenTheDBusMonitorCannotRun(t *testing.T) {
	sink := newSink()
	stick := t.TempDir()
	ud := &fakeMounts{}
	w, _ := testWatcher(t, sink, ud, &fakeMounts{})
	mi := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(mi, []byte(fakeMountinfo), 0o644); err != nil {
		t.Fatal(err)
	}
	w.mountinfoPath = mi
	w.pollEvery = 20 * time.Millisecond
	w.monitor = func(context.Context, func()) error { return errors.New("busctl: Failed to become monitor") }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Run(ctx)
	time.Sleep(100 * time.Millisecond)
	sink.none(t, 50*time.Millisecond)

	ud.set([]removableMount{{MountPoint: stick, DestClass: domain.DestUSB, Label: "S"}}, nil)
	if err := os.WriteFile(mi, []byte(fakeMountinfo+"99 22 8:49 / /media/x/S rw - vfat /dev/sdd1 rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ev := sink.next(t, "mount seen through the mountinfo change"); ev.Action != "mount" || ev.Path != stick {
		t.Fatalf("event %+v", ev)
	}
}

func TestRemovablePollsTheDriveWhenInotifyCannotWatchIt(t *testing.T) {
	sink := newSink()
	stick := t.TempDir()
	ud := &fakeMounts{mounts: []removableMount{{MountPoint: stick, DestClass: domain.DestUSB, Label: "S", User: "alice"}}}
	w, _ := testWatcher(t, sink, ud, &fakeMounts{})
	w.watchFiles = func(context.Context, string, func(string)) error { return errors.New("no space left on device") }
	polled := make(chan string, 1)
	w.pollFiles = func(_ context.Context, root, class, label string, on func(dlp.Event)) {
		polled <- root
		on(dlp.Event{Path: filepath.Join(root, "f"), DestClass: class, DestLabel: label, Action: "write", LocalUser: "wrong"})
	}
	w.reconcile(context.Background())
	_ = sink.next(t, "mount")
	select {
	case root := <-polled:
		if root != stick {
			t.Fatalf("polled %q", root)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no polling fallback")
	}
	if ev := sink.next(t, "polled write"); ev.LocalUser != "alice" {
		t.Fatalf("the polled event names %q, not the drive's user", ev.LocalUser)
	}
	w.stopAll()
}

// The locks: the Linux channels detect and flag. No file is removed, nothing unmounted or
// ejected, no fanotify permission event (that would block), no clipboard taken or cleared, no
// print job cancelled.
func TestLinuxDLPChannelsHaveNoBlockingPath(t *testing.T) {
	files := []string{"removable_linux.go", "inotify_linux.go", "print_linux.go", "clipboard_linux.go", "x11clip_linux.go", "status_linux.go"}
	forbidden := []string{"os.Remove", "unix.Unmount(", "syscall.Unmount(", "FAN_", `"Eject"`, `"PowerOff"`,
		"Cancel-Job", "SetSelectionOwner(", "x11OpSetSelectionOwner", "clearClipboard", "EmptyClipboard",
		"0x0008", "Purge-Jobs", "O_WRONLY", "O_RDWR", "os.Create", "os.WriteFile", "os.Chmod"}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, bad := range forbidden {
			if strings.Contains(string(raw), bad) {
				t.Errorf("%s contains %q", f, bad)
			}
		}
	}
}
