// Command breakglass-issue mints an offline-signed support bundle (vendor workstation only).
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	os.Exit(run())
}

func run() int {
	var (
		keyFile     = flag.String("key-file", "", "path to vendor breakglass ed25519 private key PEM (required)")
		applianceID = flag.String("appliance-id", "", "target appliance_id (deployment_id)")
		caseID      = flag.String("case-id", "", "support case id")
		supportPub  = flag.String("support-pubkey", "", "ssh-ed25519 public key line for support engineer")
		supportFile = flag.String("support-pubkey-file", "", "file containing ssh-ed25519 public key line")
		notBefore   = flag.String("not-before", "", "RFC3339 window start (default: now)")
		notAfter    = flag.String("not-after", "", "RFC3339 window end (required, max 72h after not-before)")
		outJSON     = flag.String("out", "breakglass.json", "output bundle JSON path")
	)
	flag.Parse()
	if *keyFile == "" {
		fmt.Fprintln(os.Stderr, "error: -key-file is required (never pass key material via env or argv)")
		return 2
	}
	if *applianceID == "" || *caseID == "" || *notAfter == "" {
		fmt.Fprintln(os.Stderr, "error: -appliance-id, -case-id, and -not-after are required")
		return 2
	}
	pubLine := strings.TrimSpace(*supportPub)
	if *supportFile != "" {
		raw, err := os.ReadFile(*supportFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		pubLine = strings.TrimSpace(string(raw))
	}
	if pubLine == "" {
		fmt.Fprintln(os.Stderr, "error: -support-pubkey or -support-pubkey-file is required")
		return 2
	}
	nb := time.Now().UTC()
	if *notBefore != "" {
		var err error
		nb, err = time.Parse(time.RFC3339, *notBefore)
		if err != nil {
			fmt.Fprintln(os.Stderr, "not-before:", err)
			return 2
		}
	}
	na, err := time.Parse(time.RFC3339, *notAfter)
	if err != nil {
		fmt.Fprintln(os.Stderr, "not-after:", err)
		return 2
	}
	var nonceRaw [16]byte
	if _, err := rand.Read(nonceRaw[:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	b := &bundle{
		Version:       bundleVersion,
		ApplianceID:   *applianceID,
		CaseID:        *caseID,
		SupportPubkey: pubLine,
		NotBefore:     nb.UTC().Format(time.RFC3339),
		NotAfter:      na.UTC().Format(time.RFC3339),
		IssuedAt:      time.Now().UTC().Format(time.RFC3339),
		Nonce:         "nonce-" + hex.EncodeToString(nonceRaw[:]),
	}
	if err := issueBundle(b, *keyFile, *outJSON); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("wrote %s and %s\n", *outJSON, sigPathForBundle(*outJSON))
	return 0
}