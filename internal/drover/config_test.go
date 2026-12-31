package drover

import (
	"strings"
	"testing"
)

func TestValidateOffWhenURLEmpty(t *testing.T) {
	if err := (*Config)(nil).Validate(); err != nil {
		t.Fatalf("nil: %v", err)
	}
	if err := (&Config{}).Validate(); err != nil {
		t.Fatalf("empty: %v", err)
	}
}

func TestValidateRefusesHTTPURL(t *testing.T) {
	base := Config{
		TokenFile:  "token",
		InstanceID: "web-1",
		CAPin:      "sha256:" + strings.Repeat("ab", 32),
		CACertFile: "ca.pem",
		VerifyKeys: []string{strings.Repeat("ab", 32)},
	}
	for _, raw := range []string{
		"http://127.0.0.1:8406",
		"HTTP://example.com",
		"http://drover.example",
		"ftp://127.0.0.1:8406",
		"https://",
		"not-a-url",
	} {
		c := base
		c.URL = raw
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "url must be https") {
			t.Errorf("%q: got %v, want url must be https", raw, err)
		}
	}
}

func TestValidateAcceptsHTTPS(t *testing.T) {
	c := Config{
		URL:        "https://127.0.0.1:8406",
		TokenFile:  "token",
		InstanceID: "web-1",
		CAPin:      "sha256:" + strings.Repeat("ab", 32),
		CACertFile: "ca.pem",
		VerifyKeys: []string{strings.Repeat("ab", 32)},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("https: %v", err)
	}
	c.CAPin, c.CACertFile = "", ""
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ca_pin") {
		t.Fatalf("https without pin: %v", err)
	}
}
