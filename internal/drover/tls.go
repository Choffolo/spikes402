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

// TLSConfig returns a client TLS config that trusts only certPEM (Drover's
// leaf or issuing CA) and also requires the leaf pin to match. Default
// chain verification stays on; a wrong certificate is refused.
func TLSConfig(pin string, certPEM []byte) (*tls.Config, error) {
	want := strings.ToLower(strings.TrimSpace(pin))
	if !strings.HasPrefix(want, "sha256:") || len(want) != len("sha256:")+64 {
		return nil, fmt.Errorf("drover: invalid ca_pin")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		return nil, fmt.Errorf("drover: ca_cert is not a PEM certificate")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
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
