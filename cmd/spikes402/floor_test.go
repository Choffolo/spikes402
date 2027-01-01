package main

import (
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/config"
	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
)

func TestApplyDroverClampsToFloor(t *testing.T) {
	g := applyGate(t, gate.Options{PriceSats: 10, Protect: []string{"/premium/**"}})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"}, ChallengesPerMinute: 30,
		ProtectionFloor: &config.ProtectionFloor{MinPriceSats: 5, Protect: []string{"/premium/**"}, NoFreeBots: true, MaxChallengesPerMinute: 30, SlowMode: "keep"},
	}
	t.Cleanup(func() { droverCfg = nil })

	for i, price := range []int{9, 8, 7, 6, 5, 4, 3} {
		d := droverVer(i + 1)
		d.Config.Settings.PriceSats = &price
		applyDrover(g, d)
		if g.Settings().PriceSats < 5 {
			t.Fatalf("walk-down to %d", g.Settings().PriceSats)
		}
	}

	d := droverVer(20)
	d.Config.Settings.Protect = []string{"/never-exists"}
	applyDrover(g, d)
	found := false
	for _, p := range g.Settings().Protect {
		if p == "/premium/**" {
			found = true
		}
	}
	if !found {
		t.Fatalf("protect: %v", g.Settings().Protect)
	}

	d = droverVer(21)
	d.Config.Settings.BotPolicies = map[string]drover.BotPolicy{"unknown": {Action: "free"}, "Googlebot": {Action: "free"}}
	applyDrover(g, d)
	if g.Settings().Policies["unknown"].Action == gate.ActionFree || g.Settings().Policies["Googlebot"].Action == gate.ActionFree {
		t.Fatalf("free bots: %+v", g.Settings().Policies)
	}

	paused := true
	d = droverVer(22)
	d.Config.Settings.Paused = &paused
	applyDrover(g, d)
	off := false
	d = droverVer(23)
	d.Config.Settings.Paused = &off
	applyDrover(g, d)
	if !g.Settings().Paused {
		t.Fatal("slow_mode keep lifted")
	}
}

func TestAutopilotAdaptHonoursPausedFloor(t *testing.T) {
	g := applyGate(t, gate.Options{PriceSats: 10, Protect: []string{"/premium/**"}, PausedPoWDifficulty: 36})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"}, ChallengesPerMinute: 30, PausedPoWDifficulty: 36,
		ProtectionFloor: &config.ProtectionFloor{MinPausedPoWDifficulty: 36},
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotAdapt, MinBits: 8, MaxBits: 40},
	}
	t.Cleanup(func() { droverCfg = nil })
	live := g.Settings()
	live.Autopilot = droverCfg.Autopilot
	live, _ = config.ClampLive(droverCfg.ProtectionFloor, false, false, live)
	if err := g.UpdateSettings(live); err != nil {
		t.Fatal(err)
	}
	d := droverVer(1)
	d.Config.Settings.Autopilot = &drover.Autopilot{Mode: "adapt", MinBits: 8, MaxBits: 40, MaxHours: 6}
	applyDrover(g, d)
	if g.Settings().Autopilot.Effective().MinBits < 36 {
		t.Fatalf("signed min_bits not clamped: %+v", g.Settings().Autopilot)
	}
	a, now := newAutopilot(g), time.Now()
	handlePull(g, a, now, d, nil, "")
	for i := 0; i < 3; i++ {
		handlePull(g, a, now, unreachable(d, false), errDown, "failed")
	}
	if !g.Settings().Paused || g.Settings().PausedPoWDifficulty < 36 {
		t.Fatalf("adapt started below floor: paused=%v bits=%d", g.Settings().Paused, g.Settings().PausedPoWDifficulty)
	}
	a.tick(now.Add(time.Minute))
	if g.Settings().PausedPoWDifficulty < 36 {
		t.Fatalf("adapt tick went below floor: %d", g.Settings().PausedPoWDifficulty)
	}
}

func TestStartupLoadsAndClampsAutopilot(t *testing.T) {
	cfg := &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"}, ChallengesPerMinute: 30,
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotAdapt, MinBits: 8, MaxBits: 40},
		ProtectionFloor: &config.ProtectionFloor{MinPausedPoWDifficulty: 36, LinkLoss: "slow"},
	}
	g := applyGate(t, gate.Options{PriceSats: 10, Autopilot: cfg.Autopilot, PausedPoWDifficulty: 36})
	if g.Settings().Autopilot.Mode != gate.AutopilotAdapt {
		t.Fatalf("startup autopilot not loaded: %+v", g.Settings().Autopilot)
	}
	live, why := config.ClampLive(cfg.ProtectionFloor, false, false, g.Settings())
	if err := g.UpdateSettings(live); err != nil {
		t.Fatal(err)
	}
	if len(why) == 0 || g.Settings().Autopilot.MinBits != 36 {
		t.Fatalf("startup clamp: why=%v ap=%+v", why, g.Settings().Autopilot)
	}
}

func TestApplyDroverClampsSSHPrice(t *testing.T) {
	local := "/usr/local/sbin/spikes402-ssh-allow"
	g := applyGate(t, gate.Options{
		SSHGate:  &gate.SSHGate{Helper: local, AllowSeconds: 60, Price: &gate.LoginPrice{BaseSats: 10}},
		SSHAllow: func(string, int) error { return nil },
	})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		SSHGate:         &gate.SSHGate{Helper: local, Price: &gate.LoginPrice{BaseSats: 10}},
		ProtectionFloor: &config.ProtectionFloor{MinPriceSats: 5},
	}
	t.Cleanup(func() { droverCfg = nil })
	d := droverVer(1)
	d.SSHChanged = true
	low := 1
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: local, AllowSeconds: 30, Price: &low}
	applyDrover(g, d)
	if live := g.LiveSSHGate(); live == nil || live.Price == nil || live.Price.BaseSats < 5 {
		t.Fatalf("ssh price not clamped: %+v", live)
	}
	d = droverVer(2)
	d.SSHChanged = true
	d.Config.Settings.SSHGate = &drover.SSHGate{Helper: local, AllowSeconds: 30}
	applyDrover(g, d)
	if live := g.LiveSSHGate(); live == nil || live.Price == nil || live.Price.BaseSats < 5 {
		t.Fatalf("removed ssh price not restored: %+v", live)
	}
}

func TestSSHRevertClampsPrice(t *testing.T) {
	local := "/usr/local/sbin/spikes402-ssh-allow"
	g := applyGate(t, gate.Options{
		SSHGate:  &gate.SSHGate{Helper: local, AllowSeconds: 60, Price: &gate.LoginPrice{BaseSats: 10}},
		SSHAllow: func(string, int) error { return nil },
	})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		SSHGate:         &gate.SSHGate{Helper: local, Price: &gate.LoginPrice{BaseSats: 10}},
		ProtectionFloor: &config.ProtectionFloor{MinPriceSats: 5},
	}
	t.Cleanup(func() { droverCfg = nil })

	low := 1
	prev := toGateSSH(g, &drover.SSHGate{Helper: local, AllowSeconds: 60, Price: &low})
	if err := setLiveSSHGate(g, prev); err != nil {
		t.Fatal(err)
	}
	if live := g.LiveSSHGate(); live == nil || live.Price == nil || live.Price.BaseSats < 5 {
		t.Fatalf("revert restored a below-floor ssh price: %+v", live)
	}

	prev = toGateSSH(g, &drover.SSHGate{Helper: local, AllowSeconds: 60})
	if err := setLiveSSHGate(g, prev); err != nil {
		t.Fatal(err)
	}
	if live := g.LiveSSHGate(); live == nil || live.Price == nil || live.Price.BaseSats < 5 {
		t.Fatalf("revert restored a missing ssh price: %+v", live)
	}
}

func TestSlowModeKeepHoldsOperatorPauseDuringOutage(t *testing.T) {
	g := applyGate(t, gate.Options{PriceSats: 10, Protect: []string{"/premium/**"}})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		ProtectionFloor: &config.ProtectionFloor{SlowMode: "keep"},
	}
	t.Cleanup(func() { droverCfg = nil })

	a, now := newAutopilot(g), time.Now()
	d := droverVer(1)
	off := false
	d.Config.Settings.Paused = &off
	handlePull(g, a, now, d, nil, "")
	for i := 0; i < 3; i++ {
		handlePull(g, a, now, unreachable(d, false), errDown, "failed")
	}
	s := g.Settings()
	s.Paused = true
	if err := g.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	d2 := droverVer(2)
	d2.Config.Settings.Paused = &off
	handlePull(g, a, now, d2, nil, "failed")
	if !g.Settings().Paused {
		t.Fatal("slow_mode keep lifted an operator pause started during the outage")
	}
}

func TestSlowModeKeepAllowsAutopilotRestore(t *testing.T) {
	g := applyGate(t, gate.Options{
		PriceSats: 10, Protect: []string{"/premium/**"},
		Autopilot: gate.Autopilot{Mode: gate.AutopilotPause},
	})
	droverCfg = &config.Config{
		PriceSats: 10, Protect: []string{"/premium/**"},
		ProtectionFloor: &config.ProtectionFloor{SlowMode: "keep"},
		Autopilot:       gate.Autopilot{Mode: gate.AutopilotPause},
	}
	t.Cleanup(func() { droverCfg = nil })
	live := g.Settings()
	live.Autopilot = droverCfg.Autopilot
	if err := g.UpdateSettings(live); err != nil {
		t.Fatal(err)
	}
	a, now := newAutopilot(g), time.Now()
	d := droverVer(1)
	off := false
	d.Config.Settings.Paused = &off
	handlePull(g, a, now, d, nil, "")
	for i := 0; i < 3; i++ {
		handlePull(g, a, now, unreachable(d, false), errDown, "failed")
	}
	if !g.Settings().Paused {
		t.Fatal("autopilot did not pause")
	}
	handlePull(g, a, now, droverVer(2), nil, "failed")
	if g.Settings().Paused {
		t.Fatal("autopilot-started pause should restore the pre-outage state")
	}
}

func TestApplyDroverNoFloorUnchanged(t *testing.T) {
	droverCfg = nil
	g := applyGate(t, gate.Options{PriceSats: 10})
	d := droverVer(1)
	price := 2
	d.Config.Settings.PriceSats = &price
	applyDrover(g, d)
	if g.Settings().PriceSats != 2 {
		t.Fatalf("no floor changed price: %d", g.Settings().PriceSats)
	}
}
