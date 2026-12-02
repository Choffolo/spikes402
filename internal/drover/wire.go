package drover

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Wire types match Drover's signed-config JSON (internal/rollout).
// Field names, tags and types must stay in sync so HMAC verification works.

// Settings is the live-editable, non-secret subset of a wall config.
type Settings struct {
	PriceSats            *int           `json:"price_sats,omitempty"`
	Prices               map[string]int `json:"prices,omitempty"`
	Protect              []string       `json:"protect,omitempty"`
	PowSecondsPerSat     *int           `json:"pow_seconds_per_sat,omitempty"`
	ChallengesPerMinute  *int           `json:"challenges_per_minute,omitempty"`
	Paused               *bool          `json:"paused,omitempty"`
	MaxInvoicesPerMinute *int           `json:"max_invoices_per_minute,omitempty"`
	MaxPendingInvoices   *int           `json:"max_pending_invoices,omitempty"`
	LoginInvoiceLimits   *LoginLimits   `json:"login_invoice_limits,omitempty"`
	SSHGate              *SSHGate       `json:"ssh_gate,omitempty"`
}

// LoginLimits are login and SSH invoice caps.
type LoginLimits struct {
	AccountNetworkOpen      int `json:"account_network_open"`
	AccountNetworkPerMinute int `json:"account_network_per_minute"`
	NetworkPerMinute        int `json:"network_per_minute"`
	PerMinute               int `json:"per_minute"`
	Open                    int `json:"open"`
}

// SSHGate is knock-to-allow. Off until set.
type SSHGate struct {
	Helper       string `json:"helper"`
	AllowSeconds int    `json:"allow_seconds"`
	Price        *int   `json:"price,omitempty"`
}

// Config is a signed, versioned group config (image + settings).
type GroupConfig struct {
	Version            int       `json:"version"`
	Image              string    `json:"image,omitempty"`
	Settings           Settings  `json:"settings"`
	SSHGateRevertAfter string    `json:"ssh_gate_revert_after,omitempty"`
	ExpiresAt          time.Time `json:"expires_at,omitempty"`
}

// SignedConfig is a config plus a hex HMAC-SHA256 signature.
type SignedConfig struct {
	GroupConfig
	GroupID    string `json:"group_id"`
	InstanceID string `json:"instance_id"`
	Sig        string `json:"sig"`
}

// VerifyHMAC checks a Drover HMAC-SHA256 signature with a 32-byte key.
func VerifyHMAC(key []byte, sc SignedConfig) bool {
	if len(key) != 32 || sc.Sig == "" {
		return false
	}
	want, err := mac(key, sc)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(sc.Sig), []byte(want))
}

// SignHMAC is used in tests (and the lab mock) to mint a Drover-compatible signature.
func SignHMAC(key []byte, sc SignedConfig) (SignedConfig, error) {
	sum, err := mac(key, sc)
	if err != nil {
		return SignedConfig{}, err
	}
	sc.Sig = sum
	return sc, nil
}

func mac(key []byte, sc SignedConfig) (string, error) {
	payload := struct {
		GroupConfig
		GroupID    string `json:"group_id"`
		InstanceID string `json:"instance_id"`
	}{GroupConfig: sc.GroupConfig, GroupID: sc.GroupID, InstanceID: sc.InstanceID}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(b)
	return hex.EncodeToString(m.Sum(nil)), nil
}
