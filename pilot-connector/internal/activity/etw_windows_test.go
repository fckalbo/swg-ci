//go:build windows

package activity

import (
	"testing"
	"unsafe"
)

// Windows-only (compiled by GOOS=windows go vet; run on the lab PC): the real trace API and PC
// answers fit the interfaces the portable tests fake, and the wintrust structures have their
// amd64 layout. The session's calls and structures are checked in progstart_test.go.

var (
	_ etwCalls = winTrace{}
	_ enrichOS = winEnrich{}
)

func TestTheWindowsSourceUsesTheRealTraceAPI(t *testing.T) {
	src, err := NewProgramStartSource(ProgramStartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := src.(*programStartSource)
	if !ok {
		t.Fatalf("%T", src)
	}
	b, ok := p.backend.(*etwBackend)
	if !ok {
		t.Fatalf("backend %T", p.backend)
	}
	if _, ok := b.api.(winTrace); !ok || p.lowPriority == nil || eventInfoOf == nil {
		t.Fatal("not the Windows trace, priority or event description")
	}
	if p.Running() {
		t.Fatal("running before the sensor started it")
	}
}

func TestWintrustStructuresHaveTheirLayout(t *testing.T) {
	if s := unsafe.Sizeof(wintrustCatalogInfo{}); s != 72 {
		t.Errorf("WINTRUST_CATALOG_INFO %d bytes, want 72", s)
	}
	var sg cryptProviderSgnr
	if o := unsafe.Offsetof(sg.PasCertChain); o != 16 {
		t.Errorf("CRYPT_PROVIDER_SGNR.pasCertChain at %d, want 16", o)
	}
	var c cryptProviderCert
	if o := unsafe.Offsetof(c.PCert); o != 8 {
		t.Errorf("CRYPT_PROVIDER_CERT.pCert at %d, want 8", o)
	}
}
