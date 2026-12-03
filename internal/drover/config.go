package drover

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// DefaultPullInterval is how often the brick fetches a signed config.
const DefaultPullInterval = time.Minute

// DefaultRevert is the local ssh_gate confirm-or-revert timer.
const DefaultRevert = 5 * time.Minute

// Config is the optional outbound pull client. It is off until URL is set.
type Config struct {
	// URL is the Drover control-plane base, e.g. "https://127.0.0.1:8406".
	// Empty means the client is off.
	URL string `json:"url,omitempty"`
	// TokenFile is a 0600 file holding the group install token (never logged).
	TokenFile string `json:"token_file,omitempty"`
	// InstanceID is this wall's id within the group.
	InstanceID string `json:"instance_id,omitempty"`
	Site       string `json:"site,omitempty"`
	Technology string `json:"technology,omitempty"`
	// CAPin is "sha256:" plus the hex SHA-256 of Drover's leaf certificate
	// (DER). Required when URL is https. See docs in Drover INSTALLATIONS.md.
	CAPin string `json:"ca_pin,omitempty"`
	// CACertFile is a PEM of Drover's leaf (or issuing CA). Required when
	// URL is https. Combined with CAPin so default chain verification
	// stays on and a wrong certificate is still refused.
	CACertFile string `json:"ca_cert,omitempty"`
	// VerifyKeys are Ed25519 public keys (32-byte hex or PEM) used to
	// verify signed configs. The brick never holds a private key.
	// More than one key is allowed so a rotation can overlap.
	VerifyKeys []string `json:"verify_keys,omitempty"`
	// VerifyKeysFile is a file of public keys (PEM or one hex key per
	// line). Combined with VerifyKeys.
	VerifyKeysFile string `json:"verify_keys_file,omitempty"`
	// PullInterval is how often to pull (default 1m). JSON is a duration string.
	PullInterval string `json:"pull_interval,omitempty"`
}

// Enabled reports whether the pull client should run.
func (c *Config) Enabled() bool {
	return c != nil && strings.TrimSpace(c.URL) != ""
}

// Interval returns the pull interval, or the default.
func (c *Config) Interval() time.Duration {
	if c == nil || c.PullInterval == "" {
		return DefaultPullInterval
	}
	d, err := time.ParseDuration(c.PullInterval)
	if err != nil || d < time.Second {
		return DefaultPullInterval
	}
	return d
}

// Validate checks a configured client. It does not read secret files.
func (c *Config) Validate() error {
	if c == nil || !c.Enabled() {
		return nil
	}
	if err := requireHTTPS(c.URL); err != nil {
		return err
	}
	if c.TokenFile == "" || c.InstanceID == "" {
		return fmt.Errorf(`drover: token_file and instance_id are required when "url" is set`)
	}
	if len(c.VerifyKeys) == 0 && strings.TrimSpace(c.VerifyKeysFile) == "" {
		return fmt.Errorf(`drover: verify_keys or verify_keys_file is required when "url" is set`)
	}
	if c.CAPin == "" || c.CACertFile == "" {
		return fmt.Errorf("drover: ca_pin and ca_cert are required for https")
	}
	if c.CAPin != "" && !strings.HasPrefix(strings.ToLower(c.CAPin), "sha256:") {
		return fmt.Errorf(`drover: ca_pin must be "sha256:" followed by a hex digest`)
	}
	if c.PullInterval != "" {
		if _, err := time.ParseDuration(c.PullInterval); err != nil {
			return fmt.Errorf("drover: pull_interval: %w", err)
		}
	}
	return nil
}

// requireHTTPS refuses a missing, invalid, or non-https Drover URL.
func requireHTTPS(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("drover: url must be https")
	}
	return nil
}
