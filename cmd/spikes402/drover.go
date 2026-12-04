package main

import (
	"log"
	"time"

	"github.com/Choffolo/spikes402/internal/config"
	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/pow"
)

func startDroverLoop(c *drover.Client, g *gate.Gate, cfg *config.Config) {
	if last, ok := c.Store().LastGood(); ok {
		applyDrover(g, c.Store().Unreachable())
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
	if last, ok := c.Store().LastGood(); ok {
		running = last.Version
	}
	status := ""
	for {
		d, err := c.Pull(running, status)
		if err != nil {
			// Unreachable or rejected: keep last good, maybe prudent.
			log.Printf("drover: pull: %v", d.Reason)
			applyDrover(g, d)
			if d.Prudent {
				status = "prudent"
			}
		} else {
			applyDrover(g, d)
			if d.Config.Version > 0 {
				running = d.Config.Version
			}
			if d.Prudent {
				status = "prudent"
			} else {
				status = "ok"
			}
		}
		if gate, did := c.Store().TickRevert(time.Now()); did {
			if err := g.SetSSHGate(toGateSSH(gate)); err != nil {
				log.Printf("drover: ssh_gate revert: %v", err)
			} else {
				log.Print("drover: ssh_gate change reverted (not confirmed in time)")
			}
		}
		time.Sleep(every)
	}
}

func applyDrover(g *gate.Gate, d drover.Decision) {
	if d.Config.Version == 0 && !d.Prudent {
		return
	}
	s := d.Config.Settings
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
	if s.PausedPoWDifficulty != nil && *s.PausedPoWDifficulty >= 0 && *s.PausedPoWDifficulty <= pow.MaxDifficulty {
		live.PausedPoWDifficulty = *s.PausedPoWDifficulty
	}
	if err := g.UpdateSettings(live); err != nil {
		log.Printf("drover: apply settings: %v", err)
	}
	if d.Prudent || d.SSHChanged {
		if err := g.SetSSHGate(toGateSSH(s.SSHGate)); err != nil {
			log.Printf("drover: apply ssh_gate: %v", err)
		}
	}
}

func toGateSSH(g *drover.SSHGate) *gate.SSHGate {
	if g == nil {
		return nil
	}
	out := &gate.SSHGate{Helper: g.Helper, AllowSeconds: g.AllowSeconds}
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
