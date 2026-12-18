package pin

import (
	"bytes"
	"testing"
)

func TestTrustNextMessageIncludesInterceptionWhenPresent(t *testing.T) {
	only := TrustNextMessage("P", "")
	both := TrustNextMessage("P", "I")
	if bytes.Equal(only, both) {
		t.Fatal("TrustNextMessage with interception must differ from control-plane-only")
	}
	if !bytes.Contains(both, []byte("interception_ca_pem")) {
		t.Fatal("TrustNextMessage must include interception_ca_pem in the signed payload")
	}
	if !bytes.Contains(both, []byte(KindTrustNext)) {
		t.Fatal("kind must stay swg-agent-trust-next-v1")
	}
}

func TestTrustMessageIncludesInterceptionWhenPresent(t *testing.T) {
	only := TrustMessage("P", "")
	both := TrustMessage("P", "I")
	if bytes.Equal(only, both) {
		t.Fatal("TrustMessage with interception must differ from control-plane-only")
	}
	if !bytes.Contains(both, []byte("interception_ca_pem")) {
		t.Fatal("TrustMessage must include interception_ca_pem when split CAs are live")
	}
}
