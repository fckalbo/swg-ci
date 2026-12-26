//go:build linux

package software

import (
	"context"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// W7 parity row 14 on Linux (docs/design/w7-software-sign-v2.md): the .deb enforcer accepts a
// catalogue or self-update row only under the OS-bound form (kind swg-agent-software-v3, bound to
// linux/deb by the agent itself), refuses a row of another OS before the fetch, and refuses the
// legacy forms outright (no Linux agent exists that would need them). Same rig as deb_linux_test.go.

func (r *rig) row(id, version string, body []byte, osName, format string) v3Row {
	url := "/pilot/packages/" + id + "/" + version
	if id != SelfPackage {
		url += ".deb"
	}
	return payloadRow(id, version, url, body, osName, format)
}

func TestLinuxInstallsTheSharedVectorRowSignedOnlyWithTheOSBoundForm(t *testing.T) {
	body := debBytes(4096) // sha256 in the Python vector
	r := newRig(t, body)
	r.e.Pin = func() (pin.Pin, error) { return vectorPinV3(t), nil }
	err := r.e.Install(context.Background(), wire(t, v3VectorDebRow), "tok")
	if err != nil {
		t.Fatalf("the linux/deb row signed with swg-agent-software-v3 (Python vector) was refused: %v", err)
	}
	if len(r.os.ran("/usr/bin/systemd-run")) != 1 {
		t.Fatalf("not installed: %v", r.os.calls)
	}
	if got := pin.Counters().Last(kindSoftwareV3); got != 1 {
		t.Fatalf("the OS-bound counter was not recorded under %s (got %d)", kindSoftwareV3, got)
	}
}

func TestLinuxRefusesAWindowsRowBeforeTheFetchEvenUnderADebURL(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	// A Windows row with every form, its URL ending in .deb: today's only check is the URL suffix.
	row := signRow(r.b.Key, r.row("chrome", "131.0.6778.85-1", body, "windows", "msi"), "v1", "v2", "v3")
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.app.requests() != 0 || len(r.os.ran("/usr/bin/systemd-run")) != 0 {
		t.Fatalf("a windows/msi row was fetched (%d) or installed, err=%v", r.app.requests(), err)
	}
	if got := refusalCode(t, err); got != "software:chrome:wrong_os" {
		t.Fatalf("code %q (%v)", got, err)
	}
}

func TestLinuxRefusesACatalogueRowWithoutTheOSBoundForm(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	// What the appliance signs before the change (v1 + F-115 v2, no os): a downgrade to a form
	// that does not say which OS the item is for.
	row := signRow(r.b.Key, r.row("chrome", "131.0.6778.85-1", body, "", ""), "v1", "v2")
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.app.requests() != 0 || len(r.os.ran("/usr/bin/systemd-run")) != 0 {
		t.Fatalf("a row without the OS-bound form was fetched (%d) or installed, err=%v", r.app.requests(), err)
	}
	if got := refusalCode(t, err); got != "software:chrome:old_form" {
		t.Fatalf("code %q (%v)", got, err)
	}
}

func TestLinuxRefusesAReplayedOSBoundRowWithAnOlderCounter(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	if err := pin.Counters().Accept(kindSoftwareV3, 1_800_000_000_001); err != nil {
		t.Fatal(err)
	}
	row := signRow(r.b.Key, r.row("chrome", "131.0.6778.85-1", body, "linux", "deb"), "v3")
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.app.requests() != 0 {
		t.Fatalf("a replayed row was fetched (err=%v)", err)
	}
	if got := refusalCode(t, err); got != "software:chrome:stale_counter" {
		t.Fatalf("code %q (%v)", got, err)
	}
}

func TestLinuxRefusesAnOSBoundRowWhoseOSFieldWasRewritten(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	row := signRow(r.b.Key, r.row("chrome", "131.0.6778.85-1", body, "windows", "deb"), "v3")
	row.OS = "linux" // the agent binds its own platform, not the wire field
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.app.requests() != 0 {
		t.Fatalf("fetched (err=%v)", err)
	}
	if got := refusalCode(t, err); got != "software:chrome:bad_signature" {
		t.Fatalf("code %q (%v)", got, err)
	}
}

func TestLinuxSelfUpdateNeedsTheOSBoundForm(t *testing.T) {
	body := debBytes(4096)
	r := newRig(t, body)
	r.self(t, "1.1.0")
	r.os.version = "1.2.0"
	r.os.query = "ii \t1.2.0\n"
	legacy := signRow(r.b.Key, r.row(SelfPackage, "1.2.0", body, "", ""), "v1", "v2")
	err := r.e.UpdateSelf(context.Background(), wire(t, legacy), "tok")
	if r.app.requests() != 0 || len(r.os.ran("/usr/bin/systemd-run")) != 0 {
		t.Fatalf("an agent update without the OS-bound form was fetched (%d) or installed, err=%v", r.app.requests(), err)
	}
	if got := refusalCode(t, err); got != "software:amastan-agent:old_form" {
		t.Fatalf("code %q (%v)", got, err)
	}
	// The same update under the OS-bound form goes ahead (restart_pending: the fake postinst did
	// not restart the service).
	fresh := signRow(r.b.Key, r.row(SelfPackage, "1.2.0", body, "linux", "deb"), "v3")
	err = r.e.UpdateSelf(context.Background(), wire(t, fresh), "tok")
	if got := refusalCode(t, err); got != "software:amastan-agent:restart_pending" {
		t.Fatalf("code %q (%v)", got, err)
	}
}
