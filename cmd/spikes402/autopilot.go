package main

import (
	"log"
	"time"

	"github.com/Choffolo/spikes402/internal/config"
	"github.com/Choffolo/spikes402/internal/gate"
)

// lostAfter is how many failed pulls in a row mean the Drover link is lost.
const lostAfter = 3

// baselineMinutes is how much load history (one sample a minute, taken
// while the link is up) sets the normal 402 rate for the adapt mode.
// minBaseline is the floor of that rate (requests per minute): a quiet
// site must not treat a handful of visitors as a spike.
const baselineMinutes = 30
const minBaseline = 10

// autopilot keeps a wall working on its own while the Drover link is lost,
// as the admin chose (gate.Settings.Autopilot). It never opens anything,
// never calls out, and is undone when a valid signed config arrives.
type autopilot struct {
	g *gate.Gate

	fails   int
	lost    bool
	lostAt  time.Time
	engaged bool // the autopilot changed the live settings
	before  gate.Settings
	floor   int // adapt: lowest difficulty while lost
	applied gate.Settings
	capped  bool

	lastCount uint64
	history   []uint64 // 402s per minute while the link was up
}

func newAutopilot(g *gate.Gate) *autopilot {
	return &autopilot{g: g, lastCount: g.Challenges()}
}

// pulled records the result of one pull. ok means a valid, unexpired signed
// config was accepted; prudent means the last good config has expired.
// Call it before applying the new config, so signed values win.
func (a *autopilot) pulled(now time.Time, ok, prudent bool) {
	if ok && !prudent {
		a.fails = 0
		if a.lost {
			a.restore("Drover link is back")
		}
		a.lost = false
		return
	}
	a.fails++
	if !a.lost && (a.fails >= lostAfter || prudent) {
		a.lost, a.lostAt, a.capped = true, now, false
		a.engage()
	}
}

func (a *autopilot) engage() {
	live := a.g.Settings()
	ap := live.Autopilot.Effective()
	log.Printf("drover: link lost; autopilot %s", ap.Mode)
	if ap.Mode == gate.AutopilotKeep {
		return
	}
	a.before = live
	if ap.Mode == gate.AutopilotAdapt {
		a.floor = ap.MinBits
		if live.Paused { // a pause in force is never made easier
			a.floor = max(a.floor, pausedBits(live))
		}
		live.PausedPoWDifficulty = a.floor
	}
	live.Paused = true
	a.update(live)
}

// tick runs once a minute: it samples load and, in adapt mode while the
// link is lost, moves the difficulty one bit at a time.
func (a *autopilot) tick(now time.Time) {
	count := a.g.Challenges()
	rate := count - a.lastCount
	a.lastCount = count
	if !a.lost {
		a.history = append(a.history, rate)
		if len(a.history) > baselineMinutes {
			a.history = a.history[1:]
		}
		return
	}
	live := a.g.Settings()
	ap := live.Autopilot.Effective()
	if a.engaged && ap.Mode == gate.AutopilotKeep { // changed locally while lost
		a.restore("autopilot set to keep")
		return
	}
	if ap.Mode != gate.AutopilotAdapt || !live.Paused || a.capped {
		return
	}
	if a.floor == 0 {
		a.floor = ap.MinBits
	}
	bits := pausedBits(live)
	switch {
	case now.Sub(a.lostAt) >= time.Duration(ap.MaxHours)*time.Hour:
		bits, a.capped = a.floor, true
		log.Printf("drover: autopilot time cap reached; back to %d bits", bits)
	case rate > 2*a.baseline():
		bits = min(bits+1, ap.MaxBits)
	case rate < a.baseline():
		bits = max(bits-1, a.floor)
	}
	if bits != live.PausedPoWDifficulty {
		if !a.engaged {
			a.before = live
		}
		live.PausedPoWDifficulty = bits
		a.update(live)
	}
}

// baseline is the normal 402s per minute, at least minBaseline.
func (a *autopilot) baseline() uint64 {
	var sum uint64
	for _, r := range a.history {
		sum += r
	}
	var avg uint64
	if n := len(a.history); n > 0 {
		avg = sum / uint64(n)
	}
	return max(avg, minBaseline)
}

func (a *autopilot) update(s gate.Settings) {
	s = clampAutopilotSettings(a.g, s, a.g.Settings().Paused)
	if err := a.g.UpdateSettings(s); err != nil {
		log.Printf("drover: autopilot: %v", err)
		return
	}
	a.engaged, a.applied = true, s
}

func clampAutopilotSettings(g *gate.Gate, s gate.Settings, curPaused bool) gate.Settings {
	if droverCfg == nil || !droverCfg.ProtectionFloor.On() {
		return s
	}
	live, why := config.ClampLive(droverCfg.ProtectionFloor, droverCfg.ProtectCaseSensitive, curPaused, s)
	if len(why) > 0 {
		for _, w := range why {
			log.Printf("WARNING: protection_floor clamped autopilot settings: %s", w)
		}
		g.NoteFloorClamp(why)
	}
	if min := droverCfg.ProtectionFloor.MinPausedPoWDifficulty; min > 0 && live.Paused && pausedBits(live) < min {
		live.PausedPoWDifficulty = min
	}
	return live
}

// reassert puts the autopilot's pause back after something else (the
// switch to prudent mode) re-applied the last good config.
func (a *autopilot) reassert() {
	if !a.lost || !a.engaged {
		return
	}
	live := a.g.Settings()
	live.Paused, live.PausedPoWDifficulty = a.applied.Paused, a.applied.PausedPoWDifficulty
	a.update(live)
}

// restore puts back the pause state from before the autopilot.
func (a *autopilot) restore(why string) {
	if !a.engaged {
		return
	}
	cur := a.g.Settings()
	live := cur
	live.Paused, live.PausedPoWDifficulty = a.before.Paused, a.before.PausedPoWDifficulty
	// slow_mode keep: a pause an operator started while the link was
	// down stays. If the autopilot itself started the pause, restoring
	// the pre-outage unpaused state is allowed.
	if droverCfg != nil && droverCfg.ProtectionFloor != nil && droverCfg.ProtectionFloor.SlowMode == "keep" &&
		cur.Paused && a.before.Paused {
		live.Paused = true
	}
	if droverCfg != nil && droverCfg.ProtectionFloor != nil && droverCfg.ProtectionFloor.SlowMode == "keep" &&
		cur.Paused && !a.before.Paused && operatorPauseDuringOutage(a, cur) {
		live.Paused = true
		live.PausedPoWDifficulty = cur.PausedPoWDifficulty
	}
	keepPaused := live.Paused
	live = clampAutopilotSettings(a.g, live, keepPaused)
	if err := a.g.UpdateSettings(live); err != nil {
		log.Printf("drover: autopilot restore: %v", err)
	}
	a.engaged, a.floor = false, 0
	log.Printf("drover: %s; autopilot changes undone", why)
}

// operatorPauseDuringOutage reports a pause that is not only the
// autopilot's own engage: the wall is paused while the autopilot's
// applied state is missing or differs from what is live.
func operatorPauseDuringOutage(a *autopilot, cur gate.Settings) bool {
	if !cur.Paused {
		return false
	}
	if !a.applied.Paused {
		return true
	}
	return cur.PausedPoWDifficulty != a.applied.PausedPoWDifficulty
}

func pausedBits(s gate.Settings) int {
	if s.PausedPoWDifficulty == 0 {
		return gate.DefaultPausedPoWDifficulty
	}
	return s.PausedPoWDifficulty
}
