package gate

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Choffolo/spikes402/internal/version"
	"github.com/Choffolo/spikes402/pow"
)

// Autopilot modes: what a wall managed by Drover does on its own while the
// link to Drover is lost. The gate only stores the choice; the Drover pull
// loop acts on it.
const (
	AutopilotKeep  = "keep"  // keep the last good signed config (default)
	AutopilotPause = "pause" // switch to slow mode
	AutopilotAdapt = "adapt" // slow mode, difficulty follows load within min..max
)

// Autopilot defaults.
const (
	DefaultAutopilotMinBits  = 32
	DefaultAutopilotMaxBits  = pow.MaxDifficulty
	DefaultAutopilotMaxHours = 6
	MaxAutopilotHours        = 168
)

// Autopilot is the behaviour chosen by the admin for a lost Drover link.
// Zero values mean the defaults.
type Autopilot struct {
	Mode     string `json:"mode,omitempty"`      // "keep" (default), "pause" or "adapt"
	MinBits  int    `json:"min_bits,omitempty"`  // adapt: lowest difficulty (default 32)
	MaxBits  int    `json:"max_bits,omitempty"`  // adapt: highest difficulty (default 40)
	MaxHours int    `json:"max_hours,omitempty"` // adapt: after this, back to MinBits (default 6)
}

// Effective returns a copy with the defaults filled in.
func (a Autopilot) Effective() Autopilot {
	if a.Mode == "" {
		a.Mode = AutopilotKeep
	}
	if a.MinBits == 0 {
		a.MinBits = DefaultAutopilotMinBits
	}
	if a.MaxBits == 0 {
		a.MaxBits = DefaultAutopilotMaxBits
	}
	if a.MaxHours == 0 {
		a.MaxHours = DefaultAutopilotMaxHours
	}
	return a
}

// Validate rejects values a wall must not use.
func (a Autopilot) Validate() error {
	switch a.Mode {
	case "", AutopilotKeep, AutopilotPause, AutopilotAdapt:
	default:
		return errors.New(`autopilot "mode" must be "keep", "pause" or "adapt"`)
	}
	e := a.Effective()
	if a.MinBits < 0 || a.MaxBits < 0 || e.MinBits < 1 || e.MaxBits > pow.MaxDifficulty || e.MinBits > e.MaxBits {
		return errors.New(`autopilot "min_bits" and "max_bits" must satisfy 1 <= min_bits <= max_bits <= 40`)
	}
	if a.MaxHours < 0 || a.MaxHours > MaxAutopilotHours {
		return errors.New(`autopilot "max_hours" must be between 1 and 168`)
	}
	return nil
}

// Challenges is the number of 402 offers handed out since start. The
// autopilot reads it once a minute to see load.
func (g *Gate) Challenges() uint64 { return g.challenges.Load() }

// WallStatusPath answers a tiny, cookie-free, cacheable JSON with the pause
// state and the wall version, so a slow-mode 402 page can notice when the puzzle gets easier.
const WallStatusPath = "/.spikes402/wall-status"

func (g *Gate) serveWallStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	set := g.live.Load()
	on, clamps, _ := g.FloorStatus()
	body, _ := json.Marshal(struct {
		Paused           bool   `json:"paused"`
		PausedDifficulty int    `json:"paused_difficulty"`
		PowEnabled       bool   `json:"pow_enabled"`
		Version          string `json:"version"`
		FloorOn          bool   `json:"protection_floor,omitempty"`
		FloorClamps      uint64 `json:"floor_clamps,omitempty"`
		FloorClamped     bool   `json:"floor_clamped,omitempty"`
	}{set.Paused, pausedParams(set, pow.Params{Algorithm: pow.SHA256d}).Difficulty, !g.opt.PowDisabled, version.String(), on, clamps, clamps > 0})
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	// The same answer for everyone: a shared cache may serve it, so a crowd
	// of waiting pages does not reach the proxy more than every 15 s.
	h.Set("Cache-Control", "public, max-age=15")
	if r.Method == http.MethodGet {
		w.Write(body)
	}
}
