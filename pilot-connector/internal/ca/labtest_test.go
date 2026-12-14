package ca

import "testing"

func TestIsKnownLabTestRootOnlyMatchesLeftover(t *testing.T) {
	if !IsKnownLabTestRoot("CN=Browser GUI Test CA, O=GUI Lab Org, C=US", "") {
		t.Fatal("subject must match leftover lab CA")
	}
	if !IsKnownLabTestRoot("", "fc b7 70 95 97 e2 8c c0 0d ac cf d7 6f 8f 98 c0 34 13 3a ce") {
		t.Fatal("known leftover SHA-1 must match")
	}
	if IsKnownLabTestRoot("CN=AI-SWG Pilot CA, O=Amastan", "") {
		t.Fatal("must not match the live appliance CA")
	}
	if IsKnownLabTestRoot("CN=Microsoft Root Certificate Authority", "DF3C24F9BFD666761B268073FE06D1CC8D4F82A4") {
		t.Fatal("must never match unknown/Microsoft roots")
	}
	if IsKnownLabTestRoot("", "") {
		t.Fatal("empty must not match")
	}
}

func TestRemoveKnownLabTestRootsLinuxNoop(t *testing.T) {
	if err := RemoveKnownLabTestRoots(); err != nil {
		t.Fatal(err)
	}
}
