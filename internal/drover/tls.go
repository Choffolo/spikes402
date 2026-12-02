package drover

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ErrBadCertificate is returned when the server certificate pin does not match.
var ErrBadCertificate = errors.New("drover: certificate pin mismatch")

// PinOfDER is "sha256:" plus the hex SHA-256 of the certificate DER.
func PinOfDER(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// TLSConfig returns a client TLS config that accepts only a leaf
// certificate whose pin matches. Other certificates are rejected.
func TLSConfig(pin string) (*tls.Config, error) {
	want := strings.ToLower(strings.TrimSpace(pin))
	if !strings.HasPrefix(want, "sha256:") || len(want) != len("sha256:")+64 {
		return nil, fmt.Errorf("drover: invalid ca_pin")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Default chain verification cannot apply a leaf pin, so we skip
		// it and accept only a certificate whose sha256 pin matches.
		// lgtm[go/disabled-certificate-check]
		// codeql[go/disabled-certificate-check]
		InsecureSkipVerify: true, // #nosec G402 -- pin is checked in VerifyPeerCertificate
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("drover: server presented no certificate")
			}
			got := strings.ToLower(PinOfDER(rawCerts[0]))
			if got != want {
				return ErrBadCertificate
			}
			return nil
		},
	}, nil
}
