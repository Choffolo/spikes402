package gate

import (
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/Choffolo/spikes402/internal/botid"
	"github.com/Choffolo/spikes402/pow"
)

// Settings are the options an admin may change while the gate runs.
// Changes are swapped in atomically and apply to new 402 offers.
type Settings struct {
	PriceSats           int64
	Prices              []PriceRule // first match wins; empty means use PriceSats only
	Protect             []string    // path patterns that require payment
	Paused              bool        // slow mode: much harder proof-of-work for everyone; no invoices
	PausedPoWDifficulty int         // bits while Paused, 0 to pow.MaxDifficulty; 0 means DefaultPausedPoWDifficulty
	Autopilot           Autopilot   // what to do if the Drover link is lost (used by the pull loop)
	PoW                 func(priceSats int64) pow.Params
	Policies            map[string]Policy
	ChallengesPerMinute int
	Surge               SurgeConfig
}

// PowDisabled reports whether this gate is Lightning-only.
func (g *Gate) PowDisabled() bool { return g.opt.PowDisabled }

// SetFloorOn records whether a local protection floor is configured.
func (g *Gate) SetFloorOn(on bool) { g.floorOn = on }

// NoteFloorClamp records that a change was clamped to the local floor.
func (g *Gate) NoteFloorClamp(why []string) {
	if len(why) == 0 {
		return
	}
	g.floorMu.Lock()
	g.floorClamps++
	g.lastFloorClamp = append([]string(nil), why...)
	g.floorMu.Unlock()
}

// FloorStatus is the floor flag and clamp counter, for the dashboard
// and wall-status. No secrets.
func (g *Gate) FloorStatus() (on bool, clamps uint64, last []string) {
	g.floorMu.Lock()
	defer g.floorMu.Unlock()
	return g.floorOn, g.floorClamps, append([]string(nil), g.lastFloorClamp...)
}

// Settings returns the settings in force. Do not modify the Policies map.
func (g *Gate) Settings() Settings { return *g.live.Load() }

// UpdateSettings replaces the live settings. Validate user input with the
// config package first; this only rejects values that would break the gate.
func (g *Gate) UpdateSettings(s Settings) error {
	if s.PriceSats < 1 || s.PoW == nil || s.ChallengesPerMinute < 1 || len(s.Protect) < 1 || s.PausedPoWDifficulty < 0 || s.PausedPoWDifficulty > pow.MaxDifficulty {
		return errors.New("gate: invalid settings")
	}
	if err := s.Autopilot.Validate(); err != nil {
		return err
	}
	for _, p := range s.Policies {
		if err := p.Validate(); err != nil {
			return err
		}
	}
	g.limiter.setPerMinute(s.ChallengesPerMinute)
	s.Prices = append([]PriceRule(nil), s.Prices...)
	s.Protect = append([]string(nil), s.Protect...)
	s.Surge = cloneSurge(s.Surge)
	if g.surge != nil {
		g.surge.setConfig(s.Surge, surgePatterns(s.Protect, s.Prices))
	}
	g.live.Store(&s)
	return nil
}

// Outcome is what happened to one request to a protected path.
type Outcome string

// Outcomes, from the visitor's point of view.
const (
	OutcomePaid        Outcome = "paid"         // valid Lightning payment proof
	OutcomePoW         Outcome = "pow-solved"   // valid proof-of-work
	OutcomeChallenged  Outcome = "challenged"   // got a 402 offer
	OutcomeRejected    Outcome = "rejected"     // sent a wrong, expired or reused proof (got a new 402)
	OutcomeRateLimited Outcome = "rate-limited" // 429
	OutcomeBusy        Outcome = "busy"         // 503, proof-of-work checks full
	OutcomeBlocked     Outcome = "blocked"      // 403 by a bot policy
	OutcomeFree        Outcome = "free"         // let through by a bot policy
)

// Event describes one request to a protected path, for monitoring. It
// holds the raw client address: observers must anonymise it before
// storing or showing it.
type Event struct {
	Time     time.Time
	Client   string // rate-limit key: IPv4 address or IPv6 /64
	IP       net.IP
	Class    botid.Class
	Resource string
	Outcome  Outcome
	Sats     int64 // token price; counted as received only for OutcomePaid
}

func (g *Gate) observe(r *http.Request, class botid.Class, o Outcome, sats int64) {
	if g.opt.Observer == nil && g.opt.PublicStats == nil && g.opt.PublicSiege == nil {
		return
	}
	e := Event{Time: g.now(), Client: g.client(r), IP: g.clientIP(r), Class: class, Resource: resource(r), Outcome: o, Sats: sats}
	if g.opt.PublicStats != nil {
		g.opt.PublicStats.Observe(e)
	}
	if g.opt.PublicSiege != nil {
		g.opt.PublicSiege.Observe(e)
	}
	if g.opt.Observer != nil {
		g.opt.Observer(e)
	}
}

// Status is a snapshot of the gate's internal state for the dashboard.
type Status struct {
	OpenInvoices int                `json:"open_invoices"`
	SpentTokens  int                `json:"spent_tokens"`
	Node         NodeStatus         `json:"node"`
	Surge        []SurgeGroupStatus `json:"surge,omitempty"`
}

// NodeStatus describes the guard in front of the Lightning node.
type NodeStatus struct {
	BreakerOpen         bool      `json:"breaker_open"`
	BreakerOpenUntil    time.Time `json:"breaker_open_until,omitzero"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	InFlight            int       `json:"in_flight"`
	InvoiceBudget       float64   `json:"invoice_budget"` // invoices that may be created right now
	InvoicesCreated     uint64    `json:"invoices_created"`
	InvoiceFailures     uint64    `json:"invoice_failures"`
	LastError           string    `json:"last_error,omitempty"`
	LastErrorAt         time.Time `json:"last_error_at,omitzero"`
}

// Status returns a snapshot of the gate's state.
func (g *Gate) Status() Status {
	st := Status{OpenInvoices: g.pending.len(), SpentTokens: g.spent.len(), Node: g.node.status(g.now())}
	if g.surge != nil && g.live.Load().Surge.Active() {
		st.Surge = g.surgeStatus(g.live.Load(), g.now(), g.underPressure())
	}
	return st
}
