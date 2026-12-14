package main

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

func validateSupportPubkey(line string) error {
	_, err := parseSupportSSHKey(line)
	return err
}

func parseSupportSSHKey(line string) (ssh.PublicKey, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("empty support_pubkey")
	}
	if strings.Contains(line, "ssh-ed25519 ") {
		parts := strings.Fields(line)
		for i, p := range parts {
			if p == "ssh-ed25519" && i+1 < len(parts) {
				line = "ssh-ed25519 " + parts[i+1]
				if i+2 < len(parts) {
					line += " " + strings.Join(parts[i+2:], " ")
				}
				break
			}
		}
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, err
	}
	if pub.Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("key type %s (want ssh-ed25519)", pub.Type())
	}
	return pub, nil
}