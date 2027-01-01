package config

import (
	"fmt"
	"maps"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/pow"
)

// ProtectionFloor is the optional local minimum protection. Every key is
// optional. A signed Drover config or a dashboard edit that would go
// below the floor is applied with each offending value clamped up to
// the floor.
type ProtectionFloor struct {
	MinPriceSats           int64    `json:"min_price_sats,omitempty"`
	Protect                []string `json:"protect,omitempty"`
	SlowMode               string   `json:"slow_mode,omitempty"` // "keep": once on, slow mode stays on
	MinPausedPoWDifficulty int      `json:"min_paused_pow_difficulty,omitempty"`
	LinkLoss               string   `json:"link_loss,omitempty"` // "slow": autopilot cannot be keep
	NoFreeBots             bool     `json:"no_free_bots,omitempty"`
	MaxChallengesPerMinute int      `json:"max_challenges_per_minute,omitempty"`
}

// On reports whether any floor key is set.
func (f *ProtectionFloor) On() bool {
	if f == nil {
		return false
	}
	return f.MinPriceSats > 0 || len(f.Protect) > 0 || f.SlowMode != "" || f.MinPausedPoWDifficulty > 0 || f.LinkLoss != "" || f.NoFreeBots || f.MaxChallengesPerMinute > 0
}

// Header is the compact canonical encoding sent to Drover as
// X-Spikes402-Floor. Empty when the floor is off.
func (f *ProtectionFloor) Header() string {
	if !f.On() {
		return ""
	}
	var parts []string
	if f.LinkLoss != "" {
		parts = append(parts, "link_loss="+f.LinkLoss)
	}
	if f.MaxChallengesPerMinute > 0 {
		parts = append(parts, "max_challenges_per_minute="+strconv.Itoa(f.MaxChallengesPerMinute))
	}
	if f.MinPausedPoWDifficulty > 0 {
		parts = append(parts, "min_paused_pow_difficulty="+strconv.Itoa(f.MinPausedPoWDifficulty))
	}
	if f.MinPriceSats > 0 {
		parts = append(parts, "min_price_sats="+strconv.FormatInt(f.MinPriceSats, 10))
	}
	if f.NoFreeBots {
		parts = append(parts, "no_free_bots=true")
	}
	if len(f.Protect) > 0 {
		p := append([]string(nil), f.Protect...)
		sort.Strings(p)
		for i, pat := range p {
			p[i] = url.PathEscape(pat)
		}
		parts = append(parts, "protect="+strings.Join(p, "|"))
	}
	if f.SlowMode != "" {
		parts = append(parts, "slow_mode="+f.SlowMode)
	}
	return strings.Join(parts, ";")
}

func (f *ProtectionFloor) headerTooLong() bool {
	return f.On() && len(f.Header()) > maxFloorHeader
}

// maxFloorHeader bounds X-Spikes402-Floor.
const maxFloorHeader = 2048

func (c *Config) checkFloor() error {
	f := c.ProtectionFloor
	if f == nil {
		return nil
	}
	if f.MinPriceSats < 0 || f.MinPriceSats > maxPriceSats {
		return fmt.Errorf(`"protection_floor.min_price_sats" must be between 1 and %d`, maxPriceSats)
	}
	for _, p := range f.Protect {
		for _, r := range p {
			if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
				return fmt.Errorf(`"protection_floor.protect" pattern %q contains a control character`, p)
			}
		}
		if err := checkPathPattern("protection_floor.protect pattern", p, c.ProtectCaseSensitive); err != nil {
			return err
		}
	}
	if f.headerTooLong() {
		return fmt.Errorf(`"protection_floor" header encoding is longer than %d bytes`, maxFloorHeader)
	}
	switch f.SlowMode {
	case "", "keep":
	default:
		return fmt.Errorf(`"protection_floor.slow_mode" must be "keep" or omitted`)
	}
	maxDiff := pow.MaxDifficulty
	if c.PowAlgorithm == pow.Argon2id {
		maxDiff = pow.MaxArgonDifficulty
	}
	if f.MinPausedPoWDifficulty < 0 || f.MinPausedPoWDifficulty > maxDiff {
		return fmt.Errorf(`"protection_floor.min_paused_pow_difficulty" must be between 1 and %d`, maxDiff)
	}
	switch f.LinkLoss {
	case "", "slow":
	default:
		return fmt.Errorf(`"protection_floor.link_loss" must be "slow" or omitted`)
	}
	if f.LinkLoss == "slow" && !c.PoWOn() {
		return fmt.Errorf(`"protection_floor.link_loss" is "slow": "pow_enabled" is false, so autopilot cannot pause or adapt`)
	}
	if f.MaxChallengesPerMinute < 0 || (f.MaxChallengesPerMinute > 0 && f.MaxChallengesPerMinute < 1) {
		return fmt.Errorf(`"protection_floor.max_challenges_per_minute" must be at least 1`)
	}
	if f.MaxChallengesPerMinute > 100_000 {
		return fmt.Errorf(`"protection_floor.max_challenges_per_minute" must be at most 100000`)
	}
	return nil
}

// refuseBelowFloor refuses to start when the settings in force (the
// file, plus saved dashboard overrides) are below the floor.
func (c *Config) refuseBelowFloor() error {
	if c == nil || !c.ProtectionFloor.On() {
		return nil
	}
	if why := c.floorViolations(c.Paused); len(why) > 0 {
		return fmt.Errorf("settings are below protection_floor: %s", strings.Join(why, "; "))
	}
	return nil
}

func (c *Config) floorViolations(curPaused bool) []string {
	f := c.ProtectionFloor
	if !f.On() {
		return nil
	}
	var why []string
	if f.MinPriceSats > 0 {
		if c.PriceSats < f.MinPriceSats {
			why = append(why, fmt.Sprintf("min_price_sats: price_sats %d", c.PriceSats))
		}
		if c.SSHGate != nil && (c.SSHGate.Price == nil || c.SSHGate.Price.BaseSats < f.MinPriceSats) {
			why = append(why, "min_price_sats: ssh_gate.price")
		}
		for _, r := range c.Prices {
			if r.PriceSats < f.MinPriceSats {
				why = append(why, fmt.Sprintf("min_price_sats: prices %s %d", r.Pattern, r.PriceSats))
			}
		}
		for k, p := range c.BotPolicies {
			if p.Action == gate.ActionFree || p.Action == gate.ActionBlock {
				continue
			}
			if policyPrice(p, c.PriceSats) < f.MinPriceSats {
				why = append(why, fmt.Sprintf("min_price_sats: bot_policies %s", k))
			}
		}
	}
	for _, need := range f.Protect {
		if !protectHas(c.Protect, need, c.ProtectCaseSensitive) {
			why = append(why, "protect: missing "+need)
		}
	}
	if f.SlowMode == "keep" && curPaused && !c.Paused {
		why = append(why, "slow_mode: keep")
	}
	if f.MinPausedPoWDifficulty > 0 && c.PausedDifficulty() < f.MinPausedPoWDifficulty {
		why = append(why, fmt.Sprintf("min_paused_pow_difficulty: %d", c.PausedDifficulty()))
	}
	if f.LinkLoss == "slow" {
		mode := c.Autopilot.Effective().Mode
		if mode == gate.AutopilotKeep {
			why = append(why, "link_loss: autopilot.mode keep")
		}
	}
	if f.MinPausedPoWDifficulty > 0 && c.Autopilot.Effective().MinBits < f.MinPausedPoWDifficulty {
		why = append(why, "min_paused_pow_difficulty: autopilot.min_bits")
	}
	if f.NoFreeBots {
		for k, p := range c.BotPolicies {
			if p.Action == gate.ActionFree {
				why = append(why, "no_free_bots: "+k)
			}
		}
	}
	if f.MaxChallengesPerMinute > 0 && c.ChallengesPerMinute > f.MaxChallengesPerMinute {
		why = append(why, fmt.Sprintf("max_challenges_per_minute: %d", c.ChallengesPerMinute))
	}
	return why
}

// ClampToFloor raises every value that sits below the floor. curPaused
// is slow mode currently in force, used by slow_mode "keep". The
// returned list names each clamped field. c is updated in place.
func (c *Config) ClampToFloor(curPaused bool) []string {
	f := c.ProtectionFloor
	if !f.On() {
		return nil
	}
	var why []string
	if f.MinPriceSats > 0 {
		if c.PriceSats < f.MinPriceSats {
			why = append(why, fmt.Sprintf("price_sats %d -> %d", c.PriceSats, f.MinPriceSats))
			c.PriceSats = f.MinPriceSats
		}
		if c.SSHGate != nil && (c.SSHGate.Price == nil || c.SSHGate.Price.BaseSats < f.MinPriceSats) {
			cp := *c.SSHGate
			cp.Price = &gate.LoginPrice{BaseSats: f.MinPriceSats}
			c.SSHGate = &cp
			why = append(why, fmt.Sprintf("ssh_gate.price -> %d", f.MinPriceSats))
		}
		for i, r := range c.Prices {
			if r.PriceSats < f.MinPriceSats {
				why = append(why, fmt.Sprintf("prices %s %d -> %d", r.Pattern, r.PriceSats, f.MinPriceSats))
				c.Prices[i].PriceSats = f.MinPriceSats
			}
		}
	}
	for _, need := range f.Protect {
		if !protectHas(c.Protect, need, c.ProtectCaseSensitive) {
			c.Protect = append(c.Protect, need)
			why = append(why, "protect re-added "+need)
		}
	}
	if f.SlowMode == "keep" && curPaused && !c.Paused {
		c.Paused = true
		why = append(why, "slow_mode kept on")
	}
	if f.MinPausedPoWDifficulty > 0 && c.PausedDifficulty() < f.MinPausedPoWDifficulty {
		why = append(why, fmt.Sprintf("paused_pow_difficulty %d -> %d", c.PausedDifficulty(), f.MinPausedPoWDifficulty))
		c.PausedPoWDifficulty = f.MinPausedPoWDifficulty
	}
	if f.LinkLoss == "slow" {
		if c.Autopilot.Effective().Mode == gate.AutopilotKeep {
			c.Autopilot.Mode = gate.AutopilotPause
			why = append(why, `link_loss: autopilot.mode keep -> pause`)
		}
	}
	if f.MinPausedPoWDifficulty > 0 && c.Autopilot.Effective().MinBits < f.MinPausedPoWDifficulty {
		c.Autopilot.MinBits = f.MinPausedPoWDifficulty
		if c.Autopilot.MaxBits > 0 && c.Autopilot.MaxBits < c.Autopilot.MinBits {
			c.Autopilot.MaxBits = c.Autopilot.MinBits
		}
		why = append(why, fmt.Sprintf("autopilot.min_bits -> %d", f.MinPausedPoWDifficulty))
	}
	if f.NoFreeBots && len(c.BotPolicies) > 0 {
		pols := maps.Clone(c.BotPolicies)
		for k, p := range pols {
			if p.Action == gate.ActionFree {
				p.Action = gate.ActionBlock
				pols[k] = p
				why = append(why, "no_free_bots: "+k+" free -> block")
			}
		}
		c.BotPolicies = pols
	}
	if f.MinPriceSats > 0 && len(c.BotPolicies) > 0 {
		pols := maps.Clone(c.BotPolicies)
		for k, p := range pols {
			if p.Action == gate.ActionFree || p.Action == gate.ActionBlock {
				continue
			}
			if got := policyPrice(p, c.PriceSats); got < f.MinPriceSats {
				m := float64(f.MinPriceSats) / float64(c.PriceSats)
				p.PriceMultiplier = m
				pols[k] = p
				why = append(why, fmt.Sprintf("min_price_sats: bot_policies %s multiplier -> %g", k, m))
			}
		}
		c.BotPolicies = pols
	}
	if f.MaxChallengesPerMinute > 0 && c.ChallengesPerMinute > f.MaxChallengesPerMinute {
		why = append(why, fmt.Sprintf("challenges_per_minute %d -> %d", c.ChallengesPerMinute, f.MaxChallengesPerMinute))
		c.ChallengesPerMinute = f.MaxChallengesPerMinute
	}
	return why
}

// ClampLive applies the floor to live gate settings. caseSens and floor
// come from the local config file.
func ClampLive(floor *ProtectionFloor, caseSens bool, curPaused bool, live gate.Settings) (gate.Settings, []string) {
	if !floor.On() {
		return live, nil
	}
	c := &Config{
		ProtectionFloor:      floor,
		ProtectCaseSensitive: caseSens,
		PriceSats:            live.PriceSats,
		Prices:               append([]gate.PriceRule(nil), live.Prices...),
		Protect:              append([]string(nil), live.Protect...),
		Paused:               live.Paused,
		PausedPoWDifficulty:  live.PausedPoWDifficulty,
		Autopilot:            live.Autopilot,
		BotPolicies:          maps.Clone(live.Policies),
		ChallengesPerMinute:  live.ChallengesPerMinute,
		PowSecondsPerSat:     10,
	}
	why := c.ClampToFloor(curPaused)
	live.PriceSats = c.PriceSats
	live.Prices = c.Prices
	live.Protect = c.Protect
	live.Paused = c.Paused
	live.PausedPoWDifficulty = c.PausedPoWDifficulty
	live.Autopilot = c.Autopilot
	live.Policies = c.BotPolicies
	live.ChallengesPerMinute = c.ChallengesPerMinute
	return live, why
}

func policyPrice(p gate.Policy, base int64) int64 {
	m := p.PriceMultiplier
	if m == 0 {
		m = 1
	}
	v := math.Round(float64(base) * m)
	if v > 1e12 {
		v = 1e12
	}
	if v < 1 {
		return 1
	}
	return int64(v)
}

func protectHas(have []string, need string, caseSens bool) bool {
	for _, p := range have {
		if p == need || (!caseSens && strings.EqualFold(p, need)) {
			return true
		}
	}
	return false
}
