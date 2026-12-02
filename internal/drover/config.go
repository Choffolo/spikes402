package drover

import (
	"fmt"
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
	// SigningKeyFile is a 0600 file with the 32-byte HMAC key (hex) used
	// to verify signed configs. Never printed.
	SigningKeyFile string `json:"signing_key_file,omitempty"`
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
	if c.TokenFile == "" || c.InstanceID == "" || c.SigningKeyFile == "" {
		return fmt.Errorf(`drover: token_file, instance_id and signing_key_file are required when "url" is set`)
	}
	if strings.HasPrefix(strings.ToLower(c.URL), "https://") && (c.CAPin == "" || c.CACertFile == "") {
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
