package drover

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadVerifyKeys reads public keys from inline hex/PEM strings and from
// a file (PEM blocks or one hex key per line, # comments allowed).
// The brick never loads a private key.
func LoadVerifyKeys(inline []string, path string) ([]ed25519.PublicKey, error) {
	var pubs []ed25519.PublicKey
	for i, s := range inline {
		p, err := parsePub([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("drover verify_keys[%d]: %w", i, err)
		}
		pubs = append(pubs, p)
	}
	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- operator verify-keys path
		if err != nil {
			return nil, fmt.Errorf("drover verify_keys_file: %w", err)
		}
		more, err := parsePubFile(raw)
		if err != nil {
			return nil, fmt.Errorf("drover verify_keys_file: %w", err)
		}
		pubs = append(pubs, more...)
	}
	if len(pubs) == 0 {
		return nil, fmt.Errorf("drover: no verify keys")
	}
	return pubs, nil
}

func parsePubFile(raw []byte) ([]ed25519.PublicKey, error) {
	var pubs []ed25519.PublicKey
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" && block.Type != "ED25519 PUBLIC KEY" {
			return nil, fmt.Errorf("unexpected PEM type %q (private keys are refused)", block.Type)
		}
		p, err := parsePubPEM(block)
		if err != nil {
			return nil, err
		}
		pubs = append(pubs, p)
	}
	// Any leftover non-PEM text: hex lines.
	for _, line := range strings.Split(string(rest), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := parsePubHex(line)
		if err != nil {
			return nil, err
		}
		pubs = append(pubs, p)
	}
	if len(pubs) == 0 {
		return nil, fmt.Errorf("no public keys in file")
	}
	return pubs, nil
}

func parsePub(raw []byte) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(string(raw))
	if strings.Contains(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, fmt.Errorf("invalid PEM public key")
		}
		if block.Type != "PUBLIC KEY" && block.Type != "ED25519 PUBLIC KEY" {
			return nil, fmt.Errorf("unexpected PEM type %q (private keys are refused)", block.Type)
		}
		return parsePubPEM(block)
	}
	return parsePubHex(s)
}

func parsePubPEM(block *pem.Block) (ed25519.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("not a PKIX public key")
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an Ed25519 public key")
	}
	return pub, nil
}

func parsePubHex(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be 32-byte hex or a PEM public key")
	}
	return ed25519.PublicKey(b), nil
}
