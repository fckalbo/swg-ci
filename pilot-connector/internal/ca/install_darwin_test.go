package ca

import (
	"errors"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// W7-LINUX R2: the macOS agent is not supported (the appliance refuses its download). Install
// returned nil when nothing was imported ("OK: CA path saved"), and VerifyTrusted said yes for any
// certificate in a keychain with a known name. Both must say what is true. Built for darwin only:
// compiled on the Linux host (GOOS=darwin go vet / go test -c), not run there.

func TestDarwinInstallIsRefusedAsUnsupported(t *testing.T) {
	ca := writeTestCA(t, t.TempDir(), ApplianceCACN)
	var r *pin.Refusal
	if err := Install(ca, true); !errors.As(err, &r) || r.Code != "ca:unsupported_os" {
		t.Fatalf("want refusal ca:unsupported_os, got %v", err)
	}
}

func TestDarwinVerifyDoesNotSayTrusted(t *testing.T) {
	ca := writeTestCA(t, t.TempDir(), ApplianceCACN)
	if ok, detail := VerifyTrusted(ca); ok {
		t.Fatalf("the macOS agent does not check the keychain: must not say trusted, got %q", detail)
	}
}
