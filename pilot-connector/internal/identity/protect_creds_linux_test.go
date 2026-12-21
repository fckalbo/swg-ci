//go:build linux

package identity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L1 parity row 6: on Windows the token is DPAPI LOCAL_MACHINE. On Linux the protector is
// systemd-creds (TPM2 when the PC has one, else the host key); P1a's owner-only key file is used
// only when systemd-creds is absent; the token is never written in clear. systemd-creds is faked
// here: the tests never run the real tool.

// fakeCreds stands in for /usr/bin/systemd-creds. It "seals" with a reversible marker so a test can
// tell which key it was asked for, and records every argv.
type fakeCreds struct {
	mu       sync.Mutex
	calls    [][]string
	stdins   [][]byte
	failKeys map[string]bool // --with-key values whose encrypt fails
	failAll  bool
	tamper   bool // decrypt returns other bytes
}

func (f *fakeCreds) run(_ context.Context, args []string, stdin []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), args...))
	f.stdins = append(f.stdins, append([]byte(nil), stdin...))
	if f.failAll {
		return nil, errors.New("systemd-creds: Failed to determine local credential key: Permission denied")
	}
	if len(args) == 0 {
		return nil, errors.New("no verb")
	}
	key := ""
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--with-key="); ok {
			key = v
		}
	}
	switch args[0] {
	case "encrypt":
		if f.failKeys[key] {
			return nil, errors.New("systemd-creds: Failed to seal to TPM2: Operation not supported")
		}
		return []byte("SEALED[" + key + "]" + base64.StdEncoding.EncodeToString(stdin)), nil
	case "decrypt":
		s := string(stdin)
		i := strings.Index(s, "]")
		if !strings.HasPrefix(s, "SEALED[") || i < 0 {
			return nil, errors.New("systemd-creds: not a credential")
		}
		plain, err := base64.StdEncoding.DecodeString(s[i+1:])
		if err != nil {
			return nil, err
		}
		if f.tamper {
			return append(plain, 'X'), nil
		}
		return plain, nil
	}
	return nil, errors.New("unexpected verb " + args[0])
}

func (f *fakeCreds) argvs() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.calls...)
}

// useCreds makes systemd-creds "present" (as for the root service) with fake, and a TPM2 or not.
func useCreds(t *testing.T, fake *fakeCreds, tpm bool) {
	t.Helper()
	oldAvail, oldRun, oldTPM := credsAvailable, credsRun, tpm2Present
	t.Cleanup(func() { credsAvailable, credsRun, tpm2Present = oldAvail, oldRun, oldTPM; cacheReset() })
	cacheReset() // what another fake sealed is not this one's
	credsAvailable = func() bool { return fake != nil }
	credsRun = fake.run
	tpm2Present = func() bool { return tpm }
}

func credsStore(t *testing.T) *Store {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	ClearProtectorsForTest()
	return NewStore()
}

func stateJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func noKeyFile(t *testing.T) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(state.Dir(), "device-token.key")); err == nil {
		t.Fatal("the owner-only key file was created although systemd-creds is present")
	}
}

const credsTok = "linux-device-token-creds-0123456789"

func saveTok(t *testing.T, s *Store) error {
	t.Helper()
	return s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: credsTok, Server: "https://192.0.2.79:8443"})
}

func TestLinuxTokenIsSealedWithSystemdCredsHostKeyWithoutTPM2(t *testing.T) {
	fake := &fakeCreds{}
	useCreds(t, fake, false)
	s := credsStore(t)
	if err := saveTok(t, s); err != nil {
		t.Fatal(err)
	}
	raw := stateJSON(t)
	if bytes.Contains(raw, []byte(credsTok)) {
		t.Fatalf("state.json holds the token in clear:\n%s", raw)
	}
	noKeyFile(t)
	sealed := false
	for _, argv := range fake.argvs() {
		if argv[0] == "encrypt" {
			sealed = true
			if !hasArg(argv, "--with-key=host") {
				t.Fatalf("without a TPM2 the host key seals the token, argv=%v", argv)
			}
			if !hasArg(argv, "--name=amastan-agent-state") {
				t.Fatalf("the credential must carry its name, argv=%v", argv)
			}
		}
	}
	if !sealed {
		t.Fatal("systemd-creds encrypt was never called")
	}
	id, err := NewStore().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.DeviceToken != credsTok {
		t.Fatalf("token did not round-trip through systemd-creds, got %q", id.DeviceToken)
	}
}

func TestLinuxTokenIsSealedToTheTPM2WhenThePCHasOne(t *testing.T) {
	fake := &fakeCreds{}
	useCreds(t, fake, true)
	if err := saveTok(t, credsStore(t)); err != nil {
		t.Fatal(err)
	}
	for _, argv := range fake.argvs() {
		if argv[0] != "encrypt" {
			continue
		}
		if !hasArg(argv, "--with-key=host+tpm2") {
			t.Fatalf("with a TPM2 the token is sealed to it (and the host key), argv=%v", argv)
		}
		// Not bound to PCR 7 (the default): a Secure Boot db/dbx update must not lose the token.
		if !hasArg(argv, "--tpm2-pcrs=") {
			t.Fatalf("the TPM2 seal must not bind PCRs, argv=%v", argv)
		}
		return
	}
	t.Fatal("systemd-creds encrypt was never called")
}

func TestLinuxABrokenTPM2FallsBackToTheHostKeyNeverTheKeyFile(t *testing.T) {
	fake := &fakeCreds{failKeys: map[string]bool{"host+tpm2": true}}
	useCreds(t, fake, true)
	if err := saveTok(t, credsStore(t)); err != nil {
		t.Fatal(err)
	}
	noKeyFile(t)
	last := ""
	for _, argv := range fake.argvs() {
		if argv[0] == "encrypt" {
			for _, a := range argv {
				if v, ok := strings.CutPrefix(a, "--with-key="); ok {
					last = v
				}
			}
		}
	}
	if last != "host" {
		t.Fatalf("after a TPM2 failure the host key seals the token, last key %q", last)
	}
	if id, _ := NewStore().Load(context.Background()); id.DeviceToken != credsTok {
		t.Fatalf("token did not round-trip, got %q", id.DeviceToken)
	}
}

func TestLinuxSystemdCredsFailureRefusesTheSaveNeverKeyFileNeverClear(t *testing.T) {
	fake := &fakeCreds{failAll: true}
	useCreds(t, fake, false)
	s := credsStore(t)
	err := saveTok(t, s)
	if err == nil || !strings.Contains(err.Error(), "systemd-creds") {
		t.Fatalf("Save must refuse and name systemd-creds, got %v", err)
	}
	noKeyFile(t)
	if raw, err := os.ReadFile(state.Path()); err == nil && bytes.Contains(raw, []byte(credsTok)) {
		t.Fatalf("state.json holds the token in clear:\n%s", raw)
	}
}

func TestLinuxTheTokenIsNeverOnTheSystemdCredsCommandLine(t *testing.T) {
	fake := &fakeCreds{}
	useCreds(t, fake, true)
	s := credsStore(t)
	if err := saveTok(t, s); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore().Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, argv := range fake.argvs() {
		for _, a := range argv {
			if strings.Contains(a, credsTok) {
				t.Fatalf("the token is on argv: %v", argv)
			}
		}
		if argv[len(argv)-2] != "-" || argv[len(argv)-1] != "-" {
			t.Fatalf("systemd-creds must read stdin and write stdout (input and output '-'), argv=%v", argv)
		}
	}
}

func TestLinuxASealThatDoesNotReadBackIsRefused(t *testing.T) {
	fake := &fakeCreds{tamper: true}
	useCreds(t, fake, false)
	if err := saveTok(t, credsStore(t)); err == nil {
		t.Fatal("a sealed value that does not decrypt to the token must refuse the save")
	}
}

func TestLinuxKeyFileOnlyWhenSystemdCredsIsAbsent(t *testing.T) {
	useCreds(t, nil, false) // absent
	s := credsStore(t)
	if err := saveTok(t, s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(state.Dir(), "device-token.key")); err != nil {
		t.Fatalf("without systemd-creds the owner-only key file protects the token: %v", err)
	}
	if bytes.Contains(stateJSON(t), []byte(credsTok)) {
		t.Fatal("token in clear")
	}
}

// A PC that enrolled on the key file (Ubuntu 22.04, no systemd-creds) keeps its token after an
// upgrade brings systemd-creds; the next save seals it with systemd-creds.
func TestLinuxAKeyFileTokenStillOpensOnceSystemdCredsArrives(t *testing.T) {
	useCreds(t, nil, false)
	s := credsStore(t)
	if err := saveTok(t, s); err != nil {
		t.Fatal(err)
	}
	fake := &fakeCreds{}
	useCreds(t, fake, false)
	st := NewStore()
	id, err := st.Load(context.Background())
	if err != nil || id.DeviceToken != credsTok {
		t.Fatalf("key-file token lost when systemd-creds arrived: %q %v", id.DeviceToken, err)
	}
	if err := st.Save(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	var f struct {
		Enc []byte `json:"device_token_enc"`
	}
	if err := json.Unmarshal(stateJSON(t), &f); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(f.Enc, []byte("AMC1")) {
		t.Fatalf("the next save must seal with systemd-creds (AMC1 blob), got %q", f.Enc)
	}
	if id, _ := NewStore().Load(context.Background()); id.DeviceToken != credsTok {
		t.Fatalf("resealed token did not round-trip: %q", id.DeviceToken)
	}
}

// The detection the service uses: systemd-creds' host key and the TPM are root's. A process that
// is not root does not use it (the tests run as a user and get the key file).
func TestLinuxSystemdCredsIsOnlyUsedByRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("runs as root")
	}
	if defaultCredsAvailable() {
		t.Fatal("systemd-creds must not be used by a process that is not root")
	}
}

func TestLinuxProtectorNamesWhatProtectsTheToken(t *testing.T) {
	useCreds(t, &fakeCreds{}, true)
	if got := LinuxProtector(); !strings.Contains(got, "systemd-creds") || !strings.Contains(got, "tpm2") {
		t.Fatalf("LinuxProtector()=%q", got)
	}
	useCreds(t, nil, false)
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	if got := LinuxProtector(); !strings.Contains(got, "key file") {
		t.Fatalf("LinuxProtector()=%q", got)
	}
}

func hasArg(argv []string, want string) bool {
	for _, a := range argv {
		if a == want {
			return true
		}
	}
	return false
}
