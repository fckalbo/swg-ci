//go:build linux

package linuxagent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L1, parity row 6, end to end: the device token the appliance hands out at enrolment is
// never on disk in clear. `amastan-agent enroll` seals it with systemd-creds (TPM2 when the PC has
// one, else the host key), state.json holds only the AMC1 blob, and the service, a new process
// with nothing cached, opens it with systemd-creds decrypt. The unit tests of the protector
// (identity/protect_creds_linux_test.go) fake each step on its own; this test runs the enrol
// command, the store and a fresh read together. systemd-creds is a fake that really encrypts
// (AES-GCM, key in memory), so a token found in any file would be a real leak.
//
// Lab L must still show it with the real systemd-creds and a real TPM (core report §8 C8, C9).

type aeadCreds struct {
	mu     sync.Mutex
	aead   cipher.AEAD
	argvs  [][]string
	stdins [][]byte
}

func newAEADCreds(t *testing.T) *aeadCreds {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &aeadCreds{aead: aead}
}

func (c *aeadCreds) run(_ context.Context, args []string, stdin []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.argvs = append(c.argvs, append([]string(nil), args...))
	c.stdins = append(c.stdins, append([]byte(nil), stdin...))
	if len(args) == 0 {
		return nil, errors.New("no verb")
	}
	switch args[0] {
	case "encrypt":
		nonce := make([]byte, c.aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		return c.aead.Seal(nonce, nonce, stdin, nil), nil
	case "decrypt":
		n := c.aead.NonceSize()
		if len(stdin) < n {
			return nil, errors.New("systemd-creds: not a credential")
		}
		return c.aead.Open(nil, stdin[:n], stdin[n:], nil)
	}
	return nil, errors.New("unexpected verb " + args[0])
}

func (c *aeadCreds) calls(verb string) [][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][]string
	for _, a := range c.argvs {
		if len(a) > 0 && a[0] == verb {
			out = append(out, a)
		}
	}
	return out
}

// enrolToken is what the enrol box hands out (enroll_linux_test.go newEnrolBox).
const enrolToken = "tok-9"

// clearForms are the ways a token could sit in a file without being sealed.
func clearForms(tok string) [][]byte {
	b := []byte(tok)
	return [][]byte{
		b,
		[]byte(base64.StdEncoding.EncodeToString(b)),
		[]byte(base64.RawStdEncoding.EncodeToString(b)),
		[]byte(hex.EncodeToString(b)),
	}
}

func TestLinuxTokenIsNeverInClearFromEnrolToTheServiceRead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tpm2    bool
		wantKey string
	}{
		{"host key, no TPM2", false, "--with-key=host"},
		{"TPM2 and host key", true, "--with-key=host+tpm2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			creds := newAEADCreds(t)
			t.Cleanup(identity.UseCredsBackendForTest(creds.run, tc.tpm2))
			g := newEnrolRig(t, "", "")

			// 1. The enrol command (run as root, outside the unit).
			code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
			if code != 0 {
				t.Fatalf("enrol exit %d:\n%s", code, out)
			}
			if strings.Contains(out, enrolToken) {
				t.Fatalf("the enrol command printed the token:\n%s", out)
			}

			// 2. What is on disk: no form of the token in any file of the state folder, an AMC1
			// blob in state.json, no clear field, no key file.
			_ = filepath.WalkDir(state.Dir(), func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				raw, rerr := os.ReadFile(p)
				if rerr != nil {
					t.Fatalf("read %s: %v", p, rerr)
				}
				for _, f := range clearForms(enrolToken) {
					if bytes.Contains(raw, f) {
						t.Fatalf("%s holds the token in clear (%q)", p, f)
					}
				}
				return nil
			})
			raw, err := os.ReadFile(state.Path())
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			if _, clear := m["device_token"]; clear {
				t.Fatalf("state.json has a clear device_token field:\n%s", raw)
			}
			enc, _ := m["device_token_enc"].(string)
			blob, err := base64.StdEncoding.DecodeString(enc)
			if err != nil || !bytes.HasPrefix(blob, []byte("AMC1")) {
				t.Fatalf("device_token_enc is not a systemd-creds blob (AMC1): %q %v", enc, err)
			}
			if _, err := os.Lstat(filepath.Join(state.Dir(), "device-token.key")); err == nil {
				t.Fatal("the owner-only key file was written although systemd-creds is present")
			}

			// 3. The seal: the key asked for, and the token only ever on stdin.
			enc1 := creds.calls("encrypt")
			if len(enc1) == 0 {
				t.Fatal("systemd-creds encrypt was never run")
			}
			first := strings.Join(enc1[0], " ")
			if !strings.Contains(first, tc.wantKey+" ") && !strings.HasSuffix(first, tc.wantKey) {
				t.Fatalf("first seal %q, want %s", first, tc.wantKey)
			}
			if tc.tpm2 && !strings.Contains(first, "--tpm2-pcrs=") {
				t.Fatalf("a TPM2 seal must bind no PCR (--tpm2-pcrs=): %q", first)
			}
			for _, a := range creds.argvs {
				if strings.Contains(strings.Join(a, " "), enrolToken) {
					t.Fatalf("the token was on the systemd-creds command line: %q", a)
				}
			}

			// 4. The service: a new process, nothing cached, opens the blob with decrypt.
			identity.ForgetCredsCacheForTest()
			before := len(creds.calls("decrypt"))
			id, err := identity.NewStore().Load(context.Background())
			if err != nil {
				t.Fatalf("the service could not read what the enrol command sealed: %v", err)
			}
			if id.DeviceToken != enrolToken || id.DeviceID != "dev-9" {
				t.Fatalf("service read device=%q token ok=%v", id.DeviceID, id.DeviceToken == enrolToken)
			}
			if len(creds.calls("decrypt")) <= before {
				t.Fatal("the service read did not run systemd-creds decrypt (it was served from a cache)")
			}

			// 5. status names the protector and never prints the token.
			_, out = run(t, "", "status")
			if strings.Contains(out, enrolToken) {
				t.Fatalf("status printed the token:\n%s", out)
			}
			if !strings.Contains(out, "systemd-creds") {
				t.Fatalf("status does not name systemd-creds as the protector:\n%s", out)
			}
		})
	}
}
