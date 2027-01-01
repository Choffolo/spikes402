package main

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Choffolo/spikes402/internal/config"
	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/pow"
)

// droverCfg is the local config, used to clamp a signed change to the
// protection floor. Tests that call applyDrover leave it nil.
var droverCfg *config.Config

func startDroverLoop(c *drover.Client, g *gate.Gate, cfg *config.Config) {
	droverCfg = cfg
	discardMismatchedPendingSSH(c.Store(), g)
	if last, ok := c.Store().LastGood(); ok {
		d := c.Store().Unreachable()
		if cfg != nil {
			if err := cfg.CheckDroverSettings(last.Settings); err != nil {
				log.Printf("drover: last good signed config v%d has an ssh_gate this wall will not run: %v (keeping local helper; applying the other stored settings)", last.Version, err)
				d = pinStoredSSH(g, d)
			}
		}
		applyDrover(g, d)
		log.Printf("drover: loaded last good signed config v%d", last.Version)
	}
	if err := c.Register(); err != nil {
		log.Printf("drover: register failed (will retry): %v", err)
	} else if cfg != nil && cfg.Drover != nil {
		log.Printf("drover: registered instance %s", cfg.Drover.InstanceID)
	}
	interval := time.Minute
	if cfg != nil && cfg.Drover != nil {
		interval = cfg.Drover.Interval()
	}
	go runDroverLoop(c, g, interval)
}

func runDroverLoop(c *drover.Client, g *gate.Gate, every time.Duration) {
	if every < time.Second {
		every = time.Minute
	}
	running := 0
	status := ""
	if last, ok := c.Store().LastGood(); ok {
		running = last.Version
	}
	ap := newAutopilot(g)
	go func() {
		for now := range time.Tick(time.Minute) {
			apMu.Lock()
			ap.tick(now)
			apMu.Unlock()
		}
	}()
	for {
		d, err := c.Pull(running, status)
		if err != nil {
			log.Printf("drover: pull: %v", d.Reason)
		} else if d.Config.Version > 0 {
			running = d.Config.Version
		}
		apMu.Lock()
		status = handlePull(g, ap, time.Now(), d, err, status)
		apMu.Unlock()
		if gate, did := c.Store().TickRevert(time.Now()); did {
			if err := setLiveSSHGate(g, toGateSSH(g, gate)); err != nil {
				log.Printf("drover: ssh_gate revert: %v", err)
			} else {
				log.Print("drover: ssh_gate change reverted (not confirmed in time)")
			}
		}
		time.Sleep(every)
	}
}

// handlePull applies one pull result and returns the status to report.
// A valid config first undoes the autopilot, then applies (signed values
// win). A failed pull does not re-apply the last good config, which is
// already in force, so a local change made while the link is down stays;
// only the switch to prudent mode is applied, once. Then the autopilot
// counts the failure.
func handlePull(g *gate.Gate, ap *autopilot, now time.Time, d drover.Decision, err error, status string) string {
	if err == nil {
		ap.pulled(now, true, false)
		applyDrover(g, d)
		return "ok"
	}
	if errors.Is(err, drover.ErrIncompatible) {
		log.Printf("drover: %v (keeping last good config)", err)
		if d.Prudent && status != "prudent" {
			applyDrover(g, d)
			ap.reassert()
		}
		ap.pulled(now, false, d.Prudent)
		if d.Prudent {
			return "prudent"
		}
		return "failed"
	}
	if d.Prudent && status != "prudent" {
		applyDrover(g, d)
		ap.reassert()
	}
	ap.pulled(now, false, d.Prudent)
	if d.Prudent {
		return "prudent"
	}
	return status
}

// apMu serialises the autopilot's pull and tick paths.
var apMu sync.Mutex

func applyDrover(g *gate.Gate, d drover.Decision) {
	if d.Config.Version == 0 && !d.Prudent {
		return
	}
	s := d.Config.Settings
	if err := droverFitsWall(g, s); err != nil {
		if d.Prudent {
			applyPrudentCaps(g)
			log.Printf("drover: prudent caps applied to current settings: %v", err)
			return
		}
		log.Printf("drover: signed config ignored: %v", err)
		return
	}
	live := g.Settings()
	if s.PriceSats != nil && *s.PriceSats >= 1 {
		live.PriceSats = int64(*s.PriceSats)
	}
	if len(s.Protect) > 0 {
		live.Protect = append([]string(nil), s.Protect...)
	}
	if s.ChallengesPerMinute != nil && *s.ChallengesPerMinute >= 1 {
		live.ChallengesPerMinute = *s.ChallengesPerMinute
	}
	if s.Paused != nil {
		live.Paused = *s.Paused
	}
	if a := s.Autopilot; a != nil {
		ga := gate.Autopilot{Mode: a.Mode, MinBits: a.MinBits, MaxBits: a.MaxBits, MaxHours: a.MaxHours}
		if err := ga.Validate(); err != nil {
			log.Printf("drover: autopilot ignored: %v", err)
		} else {
			live.Autopilot = ga
		}
	}
	if s.PausedPoWDifficulty != nil && *s.PausedPoWDifficulty >= 0 && *s.PausedPoWDifficulty <= pow.MaxDifficulty {
		live.PausedPoWDifficulty = *s.PausedPoWDifficulty
	}
	// Nil leaves the policies the wall already has (its config, or a
	// later local edit). A map, including an empty one, replaces them,
	// and only after every entry is valid: one bad action or multiplier
	// keeps the previous policies.
	if s.BotPolicies != nil {
		pols, err := botPolicies(s.BotPolicies)
		if err != nil {
			log.Printf("drover: bot_policies ignored: %v", err)
		} else {
			live.Policies = pols
		}
	}
	if droverCfg != nil && droverCfg.ProtectionFloor.On() {
		var why []string
		live, why = config.ClampLive(droverCfg.ProtectionFloor, droverCfg.ProtectCaseSensitive, g.Settings().Paused, live)
		for _, w := range why {
			log.Printf("WARNING: protection_floor clamped signed config: %s", w)
		}
		if len(why) > 0 {
			g.NoteFloorClamp(why)
		}
	}
	if err := g.UpdateSettings(live); err != nil {
		log.Printf("drover: apply settings: %v", err)
	}
	// Each pull is the whole signed mcp object, applied on the wall's
	// configured routes. Nil (left out of the signed JSON) drops any
	// previous overlay. A bad tool price changes nothing.
	var free *bool
	var prices map[string]int
	if s.MCP != nil {
		free, prices = s.MCP.FreeDiscovery, s.MCP.ToolPrices
	}
	if err := g.ApplyMCP(free, prices); err != nil {
		log.Printf("drover: mcp ignored: %v", err)
	}
	if d.Prudent || d.SSHChanged {
		if err := setLiveSSHGate(g, toGateSSH(g, s.SSHGate)); err != nil {
			log.Printf("drover: apply ssh_gate: %v", err)
		}
	}
}

// setLiveSSHGate is the only path that installs a live ssh_gate from
// Drover. It clamps the Lightning price to the local floor first.
func setLiveSSHGate(g *gate.Gate, sg *gate.SSHGate) error {
	return setLiveSSHGateWith(g, sg, droverCfg)
}

// clampSSHGate raises a SSH Lightning price to min_price_sats, and
// restores a missing price so the knock cannot fall back to proof-of-work
// when the floor sets a minimum price. The local max_sats is kept.
func clampSSHGate(sg *gate.SSHGate, cfg *config.Config) (*gate.SSHGate, []string) {
	if sg == nil || cfg == nil || cfg.ProtectionFloor == nil || cfg.ProtectionFloor.MinPriceSats < 1 {
		return sg, nil
	}
	min := cfg.ProtectionFloor.MinPriceSats
	if sg.Price != nil && sg.Price.BaseSats >= min {
		return sg, nil
	}
	cp := *sg
	maxSats := int64(0)
	if sg.Price != nil {
		maxSats = sg.Price.MaxSats
	}
	if cfg.SSHGate != nil && cfg.SSHGate.Price != nil && cfg.SSHGate.Price.MaxSats > 0 {
		maxSats = cfg.SSHGate.Price.MaxSats
	}
	if maxSats > 0 && maxSats < min {
		maxSats = min
	}
	cp.Price = &gate.LoginPrice{BaseSats: min, MaxSats: maxSats}
	return &cp, []string{fmt.Sprintf("ssh_gate.price -> %d", min)}
}

func setLiveSSHGateWith(g *gate.Gate, sg *gate.SSHGate, cfg *config.Config) error {
	clamped, why := clampSSHGate(sg, cfg)
	if err := g.SetSSHGate(clamped); err != nil {
		return err
	}
	if len(why) > 0 {
		log.Printf("WARNING: protection_floor clamped %s", why[0])
		g.NoteFloorClamp(why)
	}
	return nil
}

// maxDroverBotPolicies matches the dashboard cap, so a signed config
// cannot install a larger map than a local edit.
const maxDroverBotPolicies = 100

func botPolicies(in map[string]drover.BotPolicy) (map[string]gate.Policy, error) {
	if len(in) > maxDroverBotPolicies {
		return nil, fmt.Errorf("too many bot_policies")
	}
	out := make(map[string]gate.Policy, len(in))
	for k, p := range in {
		gp := gate.Policy{Action: gate.Action(p.Action), PriceMultiplier: p.PriceMultiplier}
		if err := gp.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		out[k] = gp
	}
	return out, nil
}

// droverFitsWall refuses a signed config that this wall must not apply:
// a helper path that is not the local one, or a Lightning-only wall left
// with a proof-of-work-only setting. Nothing from that config is applied.
func droverFitsWall(g *gate.Gate, s drover.Settings) error {
	if err := sshHelperFitsWall(g, s); err != nil {
		return err
	}
	if !g.PowDisabled() {
		return nil
	}
	if a := s.Autopilot; a != nil {
		switch a.Mode {
		case gate.AutopilotPause, gate.AutopilotAdapt:
			return fmt.Errorf(`"pow_enabled" is false: signed autopilot.mode %q needs proof-of-work`, a.Mode)
		}
	}
	for k, p := range s.BotPolicies {
		if p.Action == string(gate.ActionPoWOnly) {
			return fmt.Errorf(`"pow_enabled" is false: signed bot_policies %q action "pow-only" needs proof-of-work`, k)
		}
	}
	if s.SSHGate != nil && (s.SSHGate.Price == nil || *s.SSHGate.Price < 1) {
		return fmt.Errorf(`"pow_enabled" is false: signed ssh_gate needs a Lightning price`)
	}
	return nil
}

// sshHelperFitsWall refuses a signed ssh_gate that would run a helper
// other than the one in the local config file.
func sshHelperFitsWall(g *gate.Gate, s drover.Settings) error {
	if s.SSHGate == nil {
		return nil
	}
	local := g.LocalSSHHelper()
	if local == "" {
		return errors.New(`signed ssh_gate needs "ssh_gate" in the local config file (the helper is never taken from Drover)`)
	}
	if s.SSHGate.Helper != local {
		return fmt.Errorf("signed ssh_gate.helper %q differs from the local config", s.SSHGate.Helper)
	}
	return nil
}

// applyPrudentCaps tightens the live challenge cap and never loosens it.
func applyPrudentCaps(g *gate.Gate) {
	live := g.Settings()
	if live.ChallengesPerMinute > drover.PrudentChallengesPerMinute {
		live.ChallengesPerMinute = drover.PrudentChallengesPerMinute
	}
	if droverCfg != nil && droverCfg.ProtectionFloor.On() {
		var why []string
		live, why = config.ClampLive(droverCfg.ProtectionFloor, droverCfg.ProtectCaseSensitive, live.Paused, live)
		for _, w := range why {
			log.Printf("WARNING: protection_floor clamped prudent settings: %s", w)
		}
		if len(why) > 0 {
			g.NoteFloorClamp(why)
		}
	}
	if err := g.UpdateSettings(live); err != nil {
		log.Printf("drover: prudent caps: %v", err)
	}
}

// pinStoredSSH rewrites a stored ssh_gate helper to the local path so
// other last-good settings (pause, price) can still be applied. With no
// local helper the stored ssh_gate is dropped and the knock stays off.
func pinStoredSSH(g *gate.Gate, d drover.Decision) drover.Decision {
	if d.Config.Settings.SSHGate == nil {
		return d
	}
	local := g.LocalSSHHelper()
	if local == "" {
		d.Config.Settings.SSHGate = nil
		d.SSHChanged = false
		return d
	}
	cp := *d.Config.Settings.SSHGate
	cp.Helper = local
	d.Config.Settings.SSHGate = &cp
	return d
}

func discardMismatchedPendingSSH(st *drover.Store, g *gate.Gate) {
	p, ok := st.PendingSSH()
	if !ok {
		return
	}
	local := g.LocalSSHHelper()
	bad := func(sg *drover.SSHGate) bool {
		return sg != nil && sg.Helper != local
	}
	if local == "" || bad(p.Previous) || bad(p.Applied) {
		log.Printf("drover: discarding pending ssh_gate revert whose helper is not the local one")
		st.DiscardPending()
	}
}

func toGateSSH(wall *gate.Gate, g *drover.SSHGate) *gate.SSHGate {
	if g == nil {
		return nil
	}
	helper := g.Helper
	if wall != nil {
		if local := wall.LocalSSHHelper(); local != "" {
			helper = local
		} else {
			return nil
		}
	}
	out := &gate.SSHGate{Helper: helper, AllowSeconds: g.AllowSeconds}
	if g.Price != nil {
		out.Price = &gate.LoginPrice{BaseSats: int64(*g.Price)}
	}
	return out
}

// wrapSpent returns a store that also records hashes at Drover, or the
// original store if the client is nil.
func wrapSpent(local gate.SpentStore, c *drover.Client) gate.SpentStore {
	if c == nil || local == nil {
		return local
	}
	return &drover.SharedSpent{Local: local, Client: c}
}
