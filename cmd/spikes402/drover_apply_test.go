package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

// A signed config sets pause, and the next one reverts it.
func TestApplyDroverPauseAndRevert(t *testing.T) {
	g := gate.New(gate.Options{
		PriceSats: 10,
		Protect:   []string{"/premium/**"},
		PoW:       func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		SecretKey: []byte(strings.Repeat("s", 32)),
		Lightning: lightning.NewFake(),
		Next:      http.NotFoundHandler(),

		ChallengeTTL: time.Minute, ChallengesPerMinute: 100, MaxInvoicesPerMinute: 100, MaxPendingInvoices: 100,

		PausedPoWDifficulty: 12,
	})
	decision := func(version int, paused bool) drover.Decision {
		var d drover.Decision
		d.Config.Version = version
		d.Config.Settings.Paused = &paused
		return d
	}
	applyDrover(g, decision(1, true))
	if !g.Settings().Paused {
		t.Fatal("signed config did not pause")
	}
	bits := 40
	d := decision(2, true)
	d.Config.Settings.PausedPoWDifficulty = &bits
	applyDrover(g, d)
	if g.Settings().PausedPoWDifficulty != 40 {
		t.Fatalf("signed difficulty not applied: %d", g.Settings().PausedPoWDifficulty)
	}
	tooHigh := 41
	d.Config.Settings.PausedPoWDifficulty = &tooHigh
	applyDrover(g, d)
	if g.Settings().PausedPoWDifficulty != 40 {
		t.Fatalf("out-of-range difficulty applied: %d", g.Settings().PausedPoWDifficulty)
	}
	applyDrover(g, decision(3, false))
	if g.Settings().Paused {
		t.Fatal("signed config did not revert the pause")
	}
}
