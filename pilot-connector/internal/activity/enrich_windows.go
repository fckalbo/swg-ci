//go:build windows

package activity

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The Windows answers to the enrichment worker (enrich.go): the device map, the drive type, the
// user's profile folder, Program Files, and the file's signature and version name. The signature
// never goes to the network: revocation off and cache-only URL retrieval.

var (
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	modWintrust = windows.NewLazySystemDLL("wintrust.dll")

	procSetThreadPriority = modKernel32.NewProc("SetThreadPriority")

	procWTHelperProvDataFromStateData        = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain       = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procCryptCATAdminAcquireContext          = modWintrust.NewProc("CryptCATAdminAcquireContext")
	procCryptCATAdminAcquireContext2         = modWintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminReleaseContext          = modWintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromFileHandle  = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle")
	procCryptCATAdminCalcHashFromFileHandle2 = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCatalogFromHash     = modWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATAdminReleaseCatalogContext   = modWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCryptCATCatalogInfoFromContext       = modWintrust.NewProc("CryptCATCatalogInfoFromContext")
)

const threadModeBackgroundBegin = 0x00010000 // THREAD_MODE_BACKGROUND_BEGIN: low CPU and I/O priority

// backgroundThread puts the worker on its own thread in background mode. The thread is never
// unlocked: it ends with the worker, and its background mode with it.
func backgroundThread() {
	runtime.LockOSThread()
	_, _, _ = procSetThreadPriority.Call(uintptr(windows.CurrentThread()), threadModeBackgroundBegin)
}

type winEnrich struct{}

func (winEnrich) devices() map[string]string {
	m := map[string]string{}
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return m
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		drive := string(rune('A'+i)) + ":"
		p, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		var buf [1024]uint16
		n, err := windows.QueryDosDevice(p, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		target := windows.UTF16ToString(buf[:n])
		if strings.HasPrefix(target, `\??\`) {
			continue // a subst drive: its folder is on another drive already mapped
		}
		m[target] = drive
	}
	return m
}

func (winEnrich) removable(drive string) bool {
	p, err := windows.UTF16PtrFromString(drive + `\`)
	if err != nil {
		return false
	}
	return windows.GetDriveType(p) == windows.DRIVE_REMOVABLE
}

// profileDir reads the session's user token (the service is LocalSystem) and gives its profile
// folder when the token's user is the event's user.
func (winEnrich) profileDir(session uint32, sid string) string {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(session, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil || !strings.EqualFold(u.User.Sid.String(), sid) {
		return ""
	}
	dir, err := tok.GetUserProfileDirectory()
	if err != nil {
		return ""
	}
	return dir
}

func (winEnrich) programFiles() []folderVar {
	var out []folderVar
	if d, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX86, 0); err == nil {
		out = append(out, folderVar{dir: d, name: "%PROGRAMFILES(X86)%"})
	}
	if d, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0); err == nil {
		out = append(out, folderVar{dir: d, name: "%PROGRAMFILES%"})
	}
	return out
}

func (winEnrich) stat(path string) (int64, int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	if !st.Mode().IsRegular() {
		return 0, 0, fmt.Errorf("activity: %s is not a file", path)
	}
	return st.Size(), st.ModTime().UnixNano(), nil
}

func (winEnrich) open(path string) (io.ReadCloser, error) { return os.Open(path) }

// signature: the embedded signature first, then the system catalogs for a file without one.
func (winEnrich) signature(path string) (string, string) {
	code, publisher := verifyTrust(path, nil)
	if code == 0 {
		return sigEmbedded, publisher
	}
	if code != trustNoSignature && code != trustSubjectFormUnknown && code != trustProviderUnknown {
		return signatureOf(code, false, 0), ""
	}
	inCatalog, catCode, catPublisher := verifyCatalog(path)
	sig := signatureOf(code, inCatalog, catCode)
	if sig == sigCatalog {
		return sig, catPublisher
	}
	return sig, ""
}

func trustCode(err error) uint32 {
	if err == nil {
		return 0
	}
	if errno, ok := err.(windows.Errno); ok {
		return uint32(errno)
	}
	return 0xFFFFFFFF
}

// verifyTrust runs WinVerifyTrust on a file, or on a catalog member when cat is set. Revocation
// off, cache-only URL retrieval, no UI: it never goes to the network.
func verifyTrust(path string, cat *wintrustCatalogInfo) (uint32, string) {
	data := windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		ProvFlags:        windows.WTD_REVOCATION_CHECK_NONE | windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_DISABLE_MD2_MD4,
		UIContext:        windows.WTD_UICONTEXT_EXECUTE,
	}
	var file windows.WinTrustFileInfo
	if cat != nil {
		data.UnionChoice = windows.WTD_CHOICE_CATALOG
		data.FileOrCatalogOrBlobOrSgnrOrCert = unsafe.Pointer(cat)
	} else {
		p, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return 0xFFFFFFFF, ""
		}
		file = windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(file)), FilePath: p}
		data.UnionChoice = windows.WTD_CHOICE_FILE
		data.FileOrCatalogOrBlobOrSgnrOrCert = unsafe.Pointer(&file)
	}
	code := trustCode(windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data))
	publisher := ""
	if code == 0 {
		publisher = signerName(data.StateData)
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	runtime.KeepAlive(cat)
	return code, publisher
}

// The parts of CRYPT_PROVIDER_SGNR and CRYPT_PROVIDER_CERT read for the signer (amd64).
type cryptProviderSgnr struct {
	CbStruct     uint32
	VerifyAsOf   windows.Filetime
	CsCertChain  uint32
	PasCertChain *cryptProviderCert
}

type cryptProviderCert struct {
	CbStruct uint32
	PCert    *windows.CertContext
}

// signerName is the leaf signer's display name, from the trust state.
func signerName(state windows.Handle) string {
	prov, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(state))
	if prov == 0 {
		return ""
	}
	sg, _, _ := procWTHelperGetProvSignerFromChain.Call(prov, 0, 0, 0)
	if sg == 0 {
		return ""
	}
	signer := (*cryptProviderSgnr)(unsafe.Pointer(sg))
	if signer.CsCertChain == 0 || signer.PasCertChain == nil || signer.PasCertChain.PCert == nil {
		return ""
	}
	var buf [256]uint16
	n := windows.CertGetNameString(signer.PasCertChain.PCert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &buf[0], uint32(len(buf)))
	if n <= 1 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// wintrustCatalogInfo is WINTRUST_CATALOG_INFO (72 bytes on amd64).
type wintrustCatalogInfo struct {
	CbStruct             uint32
	CatalogVersion       uint32
	CatalogFilePath      *uint16
	MemberTag            *uint16
	MemberFilePath       *uint16
	MemberFile           windows.Handle
	CalculatedFileHash   *byte
	CbCalculatedFileHash uint32
	CatalogContext       uintptr
	CatAdmin             windows.Handle
}

// catalogInfo is CATALOG_INFO.
type catalogInfo struct {
	CbStruct    uint32
	CatalogFile [windows.MAX_PATH]uint16
}

// driverActionVerify is DRIVER_ACTION_VERIFY, the catalog subsystem's policy.
var driverActionVerify = windows.GUID{Data1: 0xF750E6C3, Data2: 0x38EE, Data3: 0x11D1, Data4: [8]byte{0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}

// verifyCatalog looks the file up in the system catalogs (SHA-256, then SHA-1 for older
// catalogs) and verifies the catalog that holds it.
func verifyCatalog(path string) (inCatalog bool, code uint32, publisher string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, 0, ""
	}
	f, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return false, 0, ""
	}
	defer windows.CloseHandle(f)
	for _, sha256 := range []bool{true, false} {
		if in, c, pub := catalogLookup(p, f, sha256); in {
			return true, c, pub
		}
	}
	return false, 0, ""
}

func catalogLookup(path *uint16, f windows.Handle, sha256 bool) (bool, uint32, string) {
	var admin windows.Handle
	var r uintptr
	if sha256 {
		alg, _ := windows.UTF16PtrFromString("SHA256")
		r, _, _ = procCryptCATAdminAcquireContext2.Call(uintptr(unsafe.Pointer(&admin)), uintptr(unsafe.Pointer(&driverActionVerify)), uintptr(unsafe.Pointer(alg)), 0, 0)
	} else {
		r, _, _ = procCryptCATAdminAcquireContext.Call(uintptr(unsafe.Pointer(&admin)), uintptr(unsafe.Pointer(&driverActionVerify)), 0)
	}
	if r == 0 {
		return false, 0, ""
	}
	defer procCryptCATAdminReleaseContext.Call(uintptr(admin), 0)

	var hash [64]byte
	n := uint32(len(hash))
	if _, err := windows.Seek(f, 0, io.SeekStart); err != nil {
		return false, 0, ""
	}
	if sha256 {
		r, _, _ = procCryptCATAdminCalcHashFromFileHandle2.Call(uintptr(admin), uintptr(f), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0)
	} else {
		r, _, _ = procCryptCATAdminCalcHashFromFileHandle.Call(uintptr(f), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0)
	}
	if r == 0 || n == 0 || n > uint32(len(hash)) {
		return false, 0, ""
	}
	ctx, _, _ := procCryptCATAdminEnumCatalogFromHash.Call(uintptr(admin), uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, 0)
	if ctx == 0 {
		return false, 0, ""
	}
	defer procCryptCATAdminReleaseCatalogContext.Call(uintptr(admin), ctx, 0)
	info := catalogInfo{CbStruct: uint32(unsafe.Sizeof(catalogInfo{}))}
	if r, _, _ = procCryptCATCatalogInfoFromContext.Call(ctx, uintptr(unsafe.Pointer(&info)), 0); r == 0 {
		return true, 0xFFFFFFFF, ""
	}
	tag, _ := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash[:n])))
	cat := &wintrustCatalogInfo{
		CbStruct:             uint32(unsafe.Sizeof(wintrustCatalogInfo{})),
		CatalogFilePath:      &info.CatalogFile[0],
		MemberTag:            tag,
		MemberFilePath:       path,
		MemberFile:           f,
		CalculatedFileHash:   &hash[0],
		CbCalculatedFileHash: n,
		CatAdmin:             admin,
	}
	code, publisher := verifyTrust("", cat)
	runtime.KeepAlive(&info)
	return true, code, publisher
}

// processUser opens the new process once with PROCESS_QUERY_LIMITED_INFORMATION, checks it is
// the process of the event (same create time, so a reused PID is never misread), and gives its
// token user. Only the worker calls it, and only for an elevated start in a recorded session.
func (winEnrich) processUser(pid uint32, created int64) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", errProcessGone
	}
	defer windows.CloseHandle(h)
	if created != 0 {
		var c, x, k, u windows.Filetime
		if err := windows.GetProcessTimes(h, &c, &x, &k, &u); err != nil {
			return "", err
		}
		if int64(c.HighDateTime)<<32|int64(c.LowDateTime) != created {
			return "", errProcessGone // the PID is another process now
		}
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return "", err
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

// originalName is the version resource's OriginalFilename (file metadata, not content).
func (winEnrich) originalName(path string) string {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 || size > 1<<20 {
		return ""
	}
	buf := make([]byte, size)
	if err := windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&buf[0])); err != nil {
		return ""
	}
	var langs *[1 << 10]uint16
	var n uint32
	names := []string{}
	if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&langs), &n) == nil && langs != nil {
		for i := 0; i+1 < int(n/2) && i < 16; i += 2 {
			names = append(names, fmt.Sprintf("%04x%04x", langs[i], langs[i+1]))
		}
	}
	names = append(names, "040904b0", "040904e4", "000004b0")
	for _, lc := range names {
		var v *uint16
		var vn uint32
		if windows.VerQueryValue(unsafe.Pointer(&buf[0]), `\StringFileInfo\`+lc+`\OriginalFilename`, unsafe.Pointer(&v), &vn) == nil && v != nil && vn > 0 {
			return windows.UTF16PtrToString(v)
		}
	}
	return ""
}
