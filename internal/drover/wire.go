package drover

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Wire types match Drover's signed-config JSON (internal/rollout).
// Field names, tags and types must stay in sync so Ed25519 verification works.

const sigAlg = "ed25519"

// Settings is the live-editable, non-secret subset of a wall config.
// Field order, names, tags and types match Drover's Settings
// (internal/rollout). Both sides sign by re-encoding this struct with
// encoding/json, so a reorder would reject a good signature.
type Settings struct {
	PriceSats            *int                 `json:"price_sats,omitempty"`
	Prices               map[string]int       `json:"prices,omitempty"`
	Protect              []string             `json:"protect,omitempty"`
	PowSecondsPerSat     *int                 `json:"pow_seconds_per_sat,omitempty"`
	ChallengesPerMinute  *int                 `json:"challenges_per_minute,omitempty"`
	Paused               *bool                `json:"paused,omitempty"`
	PausedPoWDifficulty  *int                 `json:"paused_pow_difficulty,omitempty"`
	Autopilot            *Autopilot           `json:"autopilot,omitempty"`
	MaxInvoicesPerMinute *int                 `json:"max_invoices_per_minute,omitempty"`
	MaxPendingInvoices   *int                 `json:"max_pending_invoices,omitempty"`
	LoginInvoiceLimits   *LoginLimits         `json:"login_invoice_limits,omitempty"`
	SSHGate              *SSHGate             `json:"ssh_gate,omitempty"`
	BotPolicies          map[string]BotPolicy `json:"bot_policies,omitempty"`
	MCP                  *MCPSettings         `json:"mcp,omitempty"`
}

// BotPolicy is one bot_policies entry. Action is pay, pow-only, free or
// block. A missing price_multiplier means 1.
type BotPolicy struct {
	Action          string  `json:"action"`
	PriceMultiplier float64 `json:"price_multiplier,omitempty"`
}

// MCPSettings adjusts MCP routes the wall already has. It does not add
// routes. FreeDiscovery false gates every JSON-RPC method; true restores
// each route's configured free methods. ToolPrices replaces per-tool prices.
type MCPSettings struct {
	FreeDiscovery *bool          `json:"free_discovery,omitempty"`
	ToolPrices    map[string]int `json:"tool_prices,omitempty"`
}

// Autopilot is what the wall does on its own while the link is lost.
type Autopilot struct {
	Mode     string `json:"mode,omitempty"`
	MinBits  int    `json:"min_bits,omitempty"`
	MaxBits  int    `json:"max_bits,omitempty"`
	MaxHours int    `json:"max_hours,omitempty"`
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

// GroupConfig is a signed, versioned group config (image + settings).
type GroupConfig struct {
	Version            int       `json:"version"`
	Image              string    `json:"image,omitempty"`
	Settings           Settings  `json:"settings"`
	SSHGateRevertAfter string    `json:"ssh_gate_revert_after,omitempty"`
	ExpiresAt          time.Time `json:"expires_at,omitempty"`
}

// SignedConfig is a config plus an Ed25519 signature. The brick can
// verify with one or more public keys; it never holds a private key.
type SignedConfig struct {
	GroupConfig
	GroupID    string `json:"group_id"`
	InstanceID string `json:"instance_id"`
	Alg        string `json:"alg"`
	Sig        string `json:"sig"`
}

// Verify checks an Ed25519 signature against any of the public keys
// (a short list, so a key rotation can overlap). A signature from any
// other key is rejected.
func Verify(sc SignedConfig, pubs []ed25519.PublicKey) bool {
	if sc.Alg != sigAlg || sc.Sig == "" || len(pubs) == 0 {
		return false
	}
	sig, err := hex.DecodeString(sc.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg, err := payload(sc)
	if err != nil {
		return false
	}
	for _, p := range pubs {
		if len(p) == ed25519.PublicKeySize && ed25519.Verify(p, msg, sig) {
			return true
		}
	}
	return false
}

func payload(sc SignedConfig) ([]byte, error) {
	body := struct {
		GroupConfig
		GroupID    string `json:"group_id"`
		InstanceID string `json:"instance_id"`
		Alg        string `json:"alg"`
	}{GroupConfig: sc.GroupConfig, GroupID: sc.GroupID, InstanceID: sc.InstanceID, Alg: sigAlg}
	return json.Marshal(body)
}
