//go:build linux

package channels

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/osuser"
)

// W7-LINUX L5 item 1 (parity row 13): removable drives, detect and flag only.
//
// Which mounts are removable: udisks2 over D-Bus (GetManagedObjects through busctl: the
// filesystem's drive is Removable / MediaRemovable / on USB, SDIO or FireWire, or optical),
// else /proc/self/mountinfo with sysfs (the disk's "removable" flag, a USB path, an SD card,
// an sr* optical drive).
// When to look: udisks2's D-Bus signals (busctl monitor), else a change of
// /proc/self/mountinfo (read every 2 s, as Windows polls its drive letters every 2 s), plus a
// rescan every 30 s.
// What is reported: the same events as Windows: "mount" and "unmount" of the drive, and one
// "write" per file written on it (inotify close-after-write and moved-in; a polling walk when
// inotify cannot watch). Nothing is blocked, ejected or removed: USB blocking is claimed on
// neither OS (DLP_ENDPOINT_KERNEL_USB=0).

type removableMount struct {
	MountPoint string
	DestClass  string // domain.DestUSB or domain.DestBurn
	Label      string
	User       string
}

// RemovableWatcher follows removable mounts and the files written on them.
type RemovableWatcher struct {
	OnEvent func(dlp.Event)

	mu      sync.Mutex
	known   map[string]removableMount
	cancels map[string]context.CancelFunc

	listUdisks    func(ctx context.Context) ([]removableMount, error)
	listMountinfo func() ([]removableMount, error)
	monitor       func(ctx context.Context, kick func()) error // returns when the D-Bus monitor stops
	mountinfoPath string
	pollEvery     time.Duration
	rescanEvery   time.Duration
	debounce      time.Duration
	watchFiles    func(ctx context.Context, root string, onFile func(path string)) error
	pollFiles     func(ctx context.Context, root, destClass, label string, on func(dlp.Event))
}

const (
	udisksService = "org.freedesktop.UDisks2"
	busctlTimeout = 10 * time.Second
	maxWatchDepth = 6 // as the Windows polling walk
)

var (
	sysRoot        = "/sys"
	interactiveFor = osuser.Interactive
)

func NewRemovableWatcher(on func(dlp.Event)) *RemovableWatcher {
	w := &RemovableWatcher{
		OnEvent:       on,
		known:         map[string]removableMount{},
		cancels:       map[string]context.CancelFunc{},
		mountinfoPath: "/proc/self/mountinfo",
		pollEvery:     2 * time.Second,
		rescanEvery:   30 * time.Second,
		debounce:      300 * time.Millisecond,
		pollFiles:     pollNewFiles,
	}
	w.listUdisks = func(ctx context.Context) ([]removableMount, error) {
		raw, err := runBusctl(ctx, "--system", "--json=short", "call", udisksService,
			"/org/freedesktop/UDisks2", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects")
		if err != nil {
			return nil, err
		}
		return parseUdisks(raw)
	}
	w.listMountinfo = func() ([]removableMount, error) {
		raw, err := os.ReadFile(w.mountinfoPath)
		if err != nil {
			return nil, err
		}
		return parseMountinfo(raw, sysRoot)
	}
	w.monitor = udisksMonitor
	w.watchFiles = func(ctx context.Context, root string, onFile func(string)) error {
		return inotifyTree(ctx, root, maxWatchDepth, onFile)
	}
	return w
}

func (w *RemovableWatcher) Run(ctx context.Context) {
	trig := make(chan struct{}, 1)
	kick := func() {
		select {
		case trig <- struct{}{}:
		default:
		}
	}
	go w.watchMounts(ctx, kick)
	w.reconcile(ctx)
	t := time.NewTicker(w.rescanEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			w.stopAll()
			return
		case <-trig:
			// A plug-in sends a burst of signals: settle, then look once.
			select {
			case <-ctx.Done():
				w.stopAll()
				return
			case <-time.After(w.debounce):
			}
			select {
			case <-trig:
			default:
			}
			w.reconcile(ctx)
		case <-t.C:
			w.reconcile(ctx)
		}
	}
}

// watchMounts runs udisks2's D-Bus monitor, and when it cannot run (no busctl, no udisks2, not
// allowed to monitor) watches /proc/self/mountinfo instead.
func (w *RemovableWatcher) watchMounts(ctx context.Context, kick func()) {
	err := w.monitor(ctx, kick)
	if ctx.Err() != nil {
		return
	}
	log.Printf("swg-agent dlp removable: udisks2 D-Bus monitor unavailable (%v); watching %s", err, w.mountinfoPath)
	w.pollMountinfo(ctx, kick)
}

func (w *RemovableWatcher) pollMountinfo(ctx context.Context, kick func()) {
	last, _ := os.ReadFile(w.mountinfoPath)
	t := time.NewTicker(w.pollEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cur, err := os.ReadFile(w.mountinfoPath)
			if err != nil {
				continue
			}
			if !bytes.Equal(cur, last) {
				last = cur
				kick()
			}
		}
	}
}

func (w *RemovableWatcher) list(ctx context.Context) ([]removableMount, error) {
	mounts, uerr := w.listUdisks(ctx)
	if uerr == nil {
		return mounts, nil
	}
	mounts, merr := w.listMountinfo()
	if merr == nil {
		return mounts, nil
	}
	return nil, fmt.Errorf("udisks2: %v; mountinfo: %v", uerr, merr)
}

func (w *RemovableWatcher) reconcile(ctx context.Context) {
	mounts, err := w.list(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("swg-agent dlp removable: %v", err)
			SetStatus(ChannelRemovable, "error_no_mount_table")
		}
		return
	}
	SetStatus(ChannelRemovable, StatusOn)
	current := map[string]removableMount{}
	for _, m := range mounts {
		if m.User == "" {
			m.User = interactiveFor()
		}
		current[m.MountPoint] = m
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	var added []removableMount
	for mp, m := range current {
		if _, ok := w.known[mp]; !ok {
			added = append(added, m)
		}
	}
	sort.Slice(added, func(i, j int) bool { return added[i].MountPoint < added[j].MountPoint })
	for _, m := range added {
		w.emit(mountEvent(m, "mount"))
		cctx, cancel := context.WithCancel(ctx)
		w.known[m.MountPoint] = m
		w.cancels[m.MountPoint] = cancel
		go w.watchDir(cctx, m)
	}
	for mp, m := range w.known {
		if _, ok := current[mp]; ok {
			continue
		}
		if cancel, ok := w.cancels[mp]; ok {
			cancel()
			delete(w.cancels, mp)
		}
		delete(w.known, mp)
		w.emit(mountEvent(m, "unmount"))
	}
}

func (w *RemovableWatcher) emit(ev dlp.Event) {
	if w.OnEvent != nil {
		w.OnEvent(ev)
	}
}

func mountEvent(m removableMount, action string) dlp.Event {
	return dlp.Event{
		CorrelationID: dlp.NewCorrelationID(),
		Path:          m.MountPoint,
		DestClass:     m.DestClass,
		DestLabel:     m.Label,
		Action:        action,
		OccurredAt:    time.Now().UTC().Format(time.RFC3339),
		LocalUser:     m.User,
	}
}

func (w *RemovableWatcher) watchDir(ctx context.Context, m removableMount) {
	// The service's environment names no user: the event names the drive's user.
	on := func(ev dlp.Event) {
		ev.LocalUser = m.User
		w.emit(ev)
	}
	err := w.watchFiles(ctx, m.MountPoint, func(path string) {
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() {
			return // renamed away (a temporary file) or not a plain file
		}
		on(dlp.NewFileEvent(path, m.DestClass, m.Label, "write"))
	})
	if err != nil && ctx.Err() == nil {
		log.Printf("swg-agent dlp removable: inotify on %s: %v; polling it", m.MountPoint, err)
		w.pollFiles(ctx, m.MountPoint, m.DestClass, m.Label, on)
	}
}

func (w *RemovableWatcher) stopAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for mp, cancel := range w.cancels {
		cancel()
		delete(w.cancels, mp)
	}
	w.known = map[string]removableMount{}
}

// --- udisks2 over D-Bus (busctl) ---

var runBusctl = func(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, busctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "busctl", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("busctl %s: %v: %s", args[len(args)-1], err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// startMonitor starts `busctl --system --json=short monitor org.freedesktop.UDisks2` (root may
// monitor the system bus) and gives its output and its wait.
var startMonitor = func(ctx context.Context) (io.ReadCloser, func() error, error) {
	cmd := exec.CommandContext(ctx, "busctl", "--system", "--json=short", "monitor", udisksService)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=cat"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, cmd.Wait, nil
}

func udisksMonitor(ctx context.Context, kick func()) error {
	out, wait, err := startMonitor(ctx)
	if err != nil {
		return err
	}
	rerr := readMonitor(out, kick)
	_ = out.Close()
	werr := wait()
	if werr != nil {
		return fmt.Errorf("busctl monitor: %v", werr)
	}
	return rerr
}

// readMonitor kicks on each udisks2 object or property change (a mount, an unmount, a drive
// added or removed). It returns when the monitor's output ends: never a silent stop.
func readMonitor(r io.Reader, kick func()) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		var m struct {
			Type   string `json:"type"`
			Member string `json:"member"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil || m.Type != "signal" {
			continue
		}
		switch m.Member {
		case "PropertiesChanged", "InterfacesAdded", "InterfacesRemoved":
			kick()
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("udisks2 monitor ended")
}

type dbusVariant struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

type dbusProps map[string]dbusVariant

func (p dbusProps) str(name string) string {
	var s string
	if v, ok := p[name]; ok {
		_ = json.Unmarshal(v.Data, &s)
	}
	return s
}

func (p dbusProps) boolean(name string) bool {
	var b bool
	if v, ok := p[name]; ok {
		_ = json.Unmarshal(v.Data, &b)
	}
	return b
}

func (p dbusProps) strings(name string) []string {
	var s []string
	if v, ok := p[name]; ok {
		_ = json.Unmarshal(v.Data, &s)
	}
	return s
}

// byteStrings decodes an "aay" of NUL-terminated paths (Filesystem.MountPoints).
func (p dbusProps) byteStrings(name string) []string {
	var raw [][]int
	if v, ok := p[name]; ok {
		_ = json.Unmarshal(v.Data, &raw)
	}
	var out []string
	for _, r := range raw {
		b := make([]byte, 0, len(r))
		for _, c := range r {
			if c == 0 {
				break
			}
			b = append(b, byte(c))
		}
		if len(b) > 0 {
			out = append(out, string(b))
		}
	}
	return out
}

const (
	ifaceBlock      = "org.freedesktop.UDisks2.Block"
	ifaceFilesystem = "org.freedesktop.UDisks2.Filesystem"
	ifaceDrive      = "org.freedesktop.UDisks2.Drive"
)

// parseUdisks reads busctl's JSON of GetManagedObjects (a{oa{sa{sv}}}).
func parseUdisks(raw []byte) ([]removableMount, error) {
	var top struct {
		Type string                            `json:"type"`
		Data []map[string]map[string]dbusProps `json:"data"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("udisks2 objects: %v", err)
	}
	if top.Type != "a{oa{sa{sv}}}" || len(top.Data) != 1 {
		return nil, fmt.Errorf("udisks2 objects: unexpected reply type %q", top.Type)
	}
	objs := top.Data[0]
	var out []removableMount
	seen := map[string]bool{}
	for _, ifaces := range objs {
		fs, ok := ifaces[ifaceFilesystem]
		if !ok {
			continue
		}
		mps := fs.byteStrings("MountPoints")
		if len(mps) == 0 {
			continue
		}
		block := ifaces[ifaceBlock]
		drive, ok := objs[block.str("Drive")][ifaceDrive]
		if !ok {
			continue // no drive: a loop device, a device-mapper volume
		}
		class := ""
		optical := drive.boolean("Optical")
		for _, c := range drive.strings("MediaCompatibility") {
			if strings.HasPrefix(c, "optical") {
				optical = true
			}
		}
		switch bus := drive.str("ConnectionBus"); {
		case optical:
			class = domain.DestBurn
		case drive.boolean("Removable"), drive.boolean("MediaRemovable"),
			bus == "usb", bus == "sdio", bus == "ieee1394":
			class = domain.DestUSB
		default:
			continue
		}
		for _, mp := range mps {
			if seen[mp] {
				continue
			}
			seen[mp] = true
			label := block.str("IdLabel")
			if label == "" {
				label = filepath.Base(mp)
			}
			out = append(out, removableMount{MountPoint: mp, DestClass: class, Label: label, User: mediaUser(mp)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MountPoint < out[j].MountPoint })
	return out, nil
}

// mediaUser is the user udisks2 mounted the drive for: /media/<user>/… or /run/media/<user>/….
func mediaUser(mp string) string {
	for _, prefix := range []string{"/media/", "/run/media/"} {
		if rest, ok := strings.CutPrefix(mp, prefix); ok {
			if i := strings.IndexByte(rest, '/'); i > 0 {
				return rest[:i]
			}
		}
	}
	return ""
}

// --- /proc/self/mountinfo + sysfs ---

// parseMountinfo keeps the mounts of removable block devices (proc(5) mountinfo format).
func parseMountinfo(raw []byte, sys string) ([]removableMount, error) {
	var out []removableMount
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		sep := -1
		for i, x := range f {
			if x == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || len(f) < sep+3 {
			continue
		}
		majmin, mp, source := f[2], unescapeMount(f[4]), f[sep+2]
		if !strings.HasPrefix(source, "/dev/") || seen[mp] {
			continue
		}
		class := sysfsClass(sys, majmin)
		if class == "" {
			continue
		}
		seen[mp] = true
		out = append(out, removableMount{MountPoint: mp, DestClass: class, Label: filepath.Base(mp), User: mediaUser(mp)})
	}
	if len(raw) == 0 {
		return nil, errors.New("empty mount table")
	}
	return out, nil
}

// unescapeMount undoes the octal escapes of mountinfo (\040 space, \011 tab, \012, \134).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// sysfsClass says whether the block device major:minor is removable: "usb", "burn" or "".
func sysfsClass(sys, majmin string) string {
	real, err := filepath.EvalSymlinks(filepath.Join(sys, "dev", "block", majmin))
	if err != nil {
		return ""
	}
	disk := real
	if _, err := os.Stat(filepath.Join(real, "partition")); err == nil {
		disk = filepath.Dir(real)
	}
	name := filepath.Base(disk)
	for _, virt := range []string{"loop", "ram", "zram", "dm-", "md", "nbd"} {
		if strings.HasPrefix(name, virt) {
			return ""
		}
	}
	read := func(p string) string {
		b, _ := os.ReadFile(filepath.Join(disk, p))
		return strings.TrimSpace(string(b))
	}
	switch {
	case strings.HasPrefix(name, "sr"):
		return domain.DestBurn
	case read("removable") == "1":
		return domain.DestUSB
	case strings.Contains(real, "/usb"):
		return domain.DestUSB
	case strings.HasPrefix(name, "mmcblk") && read("device/type") == "SD":
		return domain.DestUSB // an SD card (an eMMC system disk says "MMC")
	}
	return ""
}
