package main

import (
	"testing"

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
