package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Choffolo/spikes402/internal/drover"
	"github.com/Choffolo/spikes402/internal/gate"
	"github.com/Choffolo/spikes402/internal/lightning"
	"github.com/Choffolo/spikes402/pow"
)

var errDown = errors.New("unreachable")

func apGate(t *testing.T, ap gate.Autopilot) *gate.Gate {
	t.Helper()
	g := gate.New(gate.Options{
		PriceSats: 10,
		Protect:   []string{"/premium/**"},
		PoW:       func(int64) pow.Params { return pow.Params{Algorithm: pow.SHA256d, Difficulty: 8} },
		SecretKey: []byte(strings.Repeat("s", 32)),
		Lightning: lightning.NewFake(),
		Next:      http.NotFoundHandler(),

		ChallengeTTL: time.Minute, ChallengesPerMinute: 1000, MaxInvoicesPerMinute: 1000, MaxPendingInvoices: 1000,
	})
	s := g.Settings()
	s.Autopilot = ap
	if err := g.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	return g
}

// hits makes n visits that each get a 402.
func hits(g *gate.Gate, n int) {
	for i := 0; i < n; i++ {
		g.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/premium/a", nil))
	}
}

func signed(version int, paused bool) drover.Decision {
	var d drover.Decision
	d.Config.Version = version
	d.Config.Settings.Paused = &paused
	return d
}

// unreachable is what a failed pull returns: the last good config.
func unreachable(last drover.Decision, prudent bool) drover.Decision {
	last.Prudent = prudent
	return last
}

func TestAutopilotKeepChangesNothing(t *testing.T) {
	g := apGate(t, gate.Autopilot{})
	a, now, last := newAutopilot(g), time.Now(), signed(1, false)
	st := handlePull(g, a, now, last, nil, "")
	for i := 0; i < 5; i++ {
		st = handlePull(g, a, now, unreachable(last, false), errDown, st)
	}
	if !a.lost || g.Settings().Paused {
		t.Fatalf("keep: lost=%v paused=%v", a.lost, g.Settings().Paused)
	}
}

func TestAutopilotPauseAfterThreeFailuresAndBack(t *testing.T) {
	g := apGate(t, gate.Autopilot{Mode: gate.AutopilotPause})
	a, now, last := newAutopilot(g), time.Now(), signed(1, false)
	st := handlePull(g, a, now, last, nil, "")
	for i := 1; i <= 2; i++ {
		st = handlePull(g, a, now, unreachable(last, false), errDown, st)
		if g.Settings().Paused {
			t.Fatalf("paused after %d failures", i)
		}
	}
	st = handlePull(g, a, now, unreachable(last, false), errDown, st)
	if !g.Settings().Paused {
		t.Fatal("not paused after 3 failures")
	}
	// A local unpause while the link is down stays.
	s := g.Settings()
	s.Paused = false
	if err := g.UpdateSettings(s); err != nil {
		t.Fatal(err)
	}
	st = handlePull(g, a, now, unreachable(last, false), errDown, st)
	if g.Settings().Paused {
		t.Fatal("a failed pull undid the local change")
	}
	s.Paused = true
	_ = g.UpdateSettings(s)
	// Link back with paused=false: the autopilot pause ends.
	if st = handlePull(g, a, now, signed(2, false), nil, st); st != "ok" || g.Settings().Paused || a.lost {
		t.Fatalf("back: status %q paused=%v lost=%v", st, g.Settings().Paused, a.lost)
	}
	// Lost again, then back with a signed pause: the signed value wins.
	for i := 0; i < 3; i++ {
		st = handlePull(g, a, now, unreachable(signed(2, false), false), errDown, st)
	}
	handlePull(g, a, now, signed(3, true), nil, st)
	if !g.Settings().Paused {
		t.Fatal("signed pause lost on return")
	}
}

// An expired config is a lost link at once, and the switch to prudent mode
// (which re-applies the last good config) keeps the autopilot pause.
func TestAutopilotPrudentEngagesAtOnce(t *testing.T) {
	g := apGate(t, gate.Autopilot{Mode: gate.AutopilotPause})
	a, now, last := newAutopilot(g), time.Now(), signed(1, false)
	st := handlePull(g, a, now, last, nil, "")
	st = handlePull(g, a, now, unreachable(last, true), errDown, st)
	if st != "prudent" || !g.Settings().Paused {
		t.Fatalf("prudent: status %q paused=%v", st, g.Settings().Paused)
	}
}

func TestAutopilotAdapt(t *testing.T) {
	g := apGate(t, gate.Autopilot{Mode: gate.AutopilotAdapt, MinBits: 32, MaxBits: 34, MaxHours: 6})
	a, t0, last := newAutopilot(g), time.Now(), signed(1, false)
	st := handlePull(g, a, t0, last, nil, "")
	for i := 0; i < 5; i++ { // observed baseline: 2/min, floored to 10
		hits(g, 2)
		a.tick(t0)
	}
	if a.baseline() != minBaseline {
		t.Fatalf("floor: baseline %d, want %d", a.baseline(), minBaseline)
	}
	for i := 0; i < 3; i++ {
		st = handlePull(g, a, t0, unreachable(last, false), errDown, st)
	}
	bits := func() int { return g.Settings().PausedPoWDifficulty }
	if !g.Settings().Paused || bits() != 32 {
		t.Fatalf("lost: paused=%v bits=%d", g.Settings().Paused, bits())
	}
	hits(g, 15) // above the floor, below 2x: hold
	a.tick(t0.Add(time.Minute))
	if bits() != 32 {
		t.Fatalf("below 2x the floor: %d", bits())
	}
	for want := 33; want <= 35; want++ { // spikes: up one bit a minute, never above max
		hits(g, 25)
		a.tick(t0.Add(time.Minute))
		if bits() != min(want, 34) {
			t.Fatalf("spike: %d bits, want %d", bits(), min(want, 34))
		}
	}
	hits(g, 15) // between 1x and 2x the floor: hold
	a.tick(t0.Add(2 * time.Minute))
	if bits() != 34 {
		t.Fatalf("hold: %d", bits())
	}
	a.tick(t0.Add(3 * time.Minute)) // calm: down one bit
	if bits() != 33 {
		t.Fatalf("calm: %d", bits())
	}
	hits(g, 10)
	a.tick(t0.Add(6 * time.Hour)) // time cap: back to min, and stays
	hits(g, 10)
	a.tick(t0.Add(6*time.Hour + time.Minute))
	if bits() != 32 || !g.Settings().Paused {
		t.Fatalf("cap: %d paused=%v", bits(), g.Settings().Paused)
	}
	handlePull(g, a, t0, signed(2, false), nil, st)
	if g.Settings().Paused || g.Settings().PausedPoWDifficulty != 0 {
		t.Fatalf("back: paused=%v bits=%d", g.Settings().Paused, g.Settings().PausedPoWDifficulty)
	}
}

// A pause already in force is never made easier by the adapt mode.
func TestAutopilotAdaptKeepsStricterPause(t *testing.T) {
	g := apGate(t, gate.Autopilot{Mode: gate.AutopilotAdapt})
	s := g.Settings()
	s.Paused, s.PausedPoWDifficulty = true, 36
	_ = g.UpdateSettings(s)
	a, now, last := newAutopilot(g), time.Now(), signed(1, true)
	st := handlePull(g, a, now, last, nil, "")
	for i := 0; i < 3; i++ {
		st = handlePull(g, a, now, unreachable(last, false), errDown, st)
	}
	a.tick(now) // no load: would go down, but not below the pause in force
	if g.Settings().PausedPoWDifficulty != 36 {
		t.Fatalf("bits %d", g.Settings().PausedPoWDifficulty)
	}
	handlePull(g, a, now, signed(2, true), nil, st)
	if !g.Settings().Paused || g.Settings().PausedPoWDifficulty != 36 {
		t.Fatalf("back: %+v", g.Settings())
	}
}

// Set to keep locally while the link is down: the autopilot steps back.
func TestAutopilotLocalKeepUndoes(t *testing.T) {
	g := apGate(t, gate.Autopilot{Mode: gate.AutopilotPause})
	a, now, last := newAutopilot(g), time.Now(), signed(1, false)
	st := handlePull(g, a, now, last, nil, "")
	for i := 0; i < 3; i++ {
		st = handlePull(g, a, now, unreachable(last, false), errDown, st)
	}
	s := g.Settings()
	s.Autopilot = gate.Autopilot{Mode: gate.AutopilotKeep}
	_ = g.UpdateSettings(s)
	a.tick(now)
	if g.Settings().Paused {
		t.Fatal("still paused after the local switch to keep")
	}
}

func TestApplyDroverAutopilot(t *testing.T) {
	g := apGate(t, gate.Autopilot{})
	d := signed(1, false)
	d.Config.Settings.Autopilot = &drover.Autopilot{Mode: "adapt", MinBits: 30, MaxBits: 38, MaxHours: 2}
	applyDrover(g, d)
	if got := g.Settings().Autopilot; got != (gate.Autopilot{Mode: "adapt", MinBits: 30, MaxBits: 38, MaxHours: 2}) {
		t.Fatalf("applied: %+v", got)
	}
	d.Config.Settings.Autopilot = &drover.Autopilot{Mode: "open"}
	applyDrover(g, d)
	if g.Settings().Autopilot.Mode != "adapt" {
		t.Fatal("an invalid autopilot was applied")
	}
}
