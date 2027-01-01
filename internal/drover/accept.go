package drover

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Errors returned when a pulled config is refused.
var (
	ErrBadSignature  = errors.New("drover: bad signature")
	ErrStaleVersion  = errors.New("drover: signed config is older than the last good one")
	ErrExpired       = errors.New("drover: signed config has expired")
	ErrWrongInstance = errors.New("drover: signed config is for a different instance")
	ErrWrongGroup    = errors.New("drover: signed config is for a different group")
	ErrNoLastGood    = errors.New("drover: no last-good config")
)

// Tight invoice / challenge caps used in prudent mode.
const (
	PrudentMaxInvoicesPerMinute = 10
	PrudentMaxPendingInvoices   = 20
	PrudentChallengesPerMinute  = 10
)

// Decision is the outcome of Accept or of a missed pull.
type Decision struct {
	Config     SignedConfig
	Prudent    bool
	SSHChanged bool
	RevertAt   time.Time
	Reason     string
}

// Store holds the last good signed config and any pending ssh_gate revert.
type Store struct {
	dir     string
	now     func() time.Time
	last    SignedConfig
	hasLast bool
	pending *sshPending
}

type sshPending struct {
	Previous  *SSHGate  `json:"previous"`
	Applied   *SSHGate  `json:"applied"`
	Deadline  time.Time `json:"deadline"`
	Confirmed bool      `json:"confirmed"`
}

// OpenStore loads last-good and pending revert state from stateDir.
func OpenStore(stateDir string) (*Store, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: stateDir, now: time.Now}
	_ = s.load()
	return s, nil
}

func (s *Store) lastPath() string    { return filepath.Join(s.dir, "drover-last-good.json") }
func (s *Store) pendingPath() string { return filepath.Join(s.dir, "ssh-gate-revert.json") }

func (s *Store) load() error {
	b, err := os.ReadFile(s.lastPath()) // #nosec G304 -- state path
	if err == nil && len(b) > 0 {
		var sc SignedConfig
		if err := json.Unmarshal(b, &sc); err != nil {
			return err
		}
		s.last, s.hasLast = sc, true
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	pb, err := os.ReadFile(s.pendingPath()) // #nosec G304 -- state path
	if err == nil && len(pb) > 0 {
		var p sshPending
		if err := json.Unmarshal(pb, &p); err != nil {
			return err
		}
		s.pending = &p
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (s *Store) saveLast() error {
	b, err := json.MarshalIndent(s.last, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.lastPath(), append(b, '\n'), 0o600)
}

func (s *Store) savePending() error {
	if s.pending == nil {
		_ = os.Remove(s.pendingPath())
		return nil
	}
	b, err := json.MarshalIndent(s.pending, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.pendingPath(), append(b, '\n'), 0o600)
}

// LastGood returns the last accepted signed config, if any.
func (s *Store) LastGood() (SignedConfig, bool) { return s.last, s.hasLast }

// PrudentNeeded reports whether the last good config has expired.
func (s *Store) PrudentNeeded(now time.Time) bool {
	if !s.hasLast {
		return false
	}
	return expired(s.last, now)
}

// Accept verifies a pulled config and records it as last good when valid.
// The payload must be signed for this instance (and this group, once it
// is known). Older versions are rejected. An expired payload is refused
// and, if a last good config exists, the caller should enter prudent mode.
func (s *Store) Accept(sc SignedConfig, pubs []ed25519.PublicKey, instanceID, groupID string) (Decision, error) {
	now := s.now()
	if !Verify(sc, pubs) {
		return Decision{Reason: "bad signature"}, ErrBadSignature
	}
	if instanceID == "" || sc.InstanceID != instanceID {
		return Decision{Reason: "wrong instance"}, ErrWrongInstance
	}
	wantGroup := groupID
	if wantGroup == "" && s.hasLast {
		wantGroup = s.last.GroupID
	}
	if wantGroup != "" && sc.GroupID != wantGroup {
		d := Decision{Reason: "wrong group"}
		if s.hasLast {
			d.Config = s.last
		}
		return d, ErrWrongGroup
	}
	if s.hasLast && sc.Version < s.last.Version {
		return Decision{Config: s.last, Reason: "stale version"}, ErrStaleVersion
	}
	if expired(sc, now) {
		d := Decision{Prudent: true, Reason: "expired"}
		if s.hasLast {
			d.Config = s.last
			d.Config.Settings = PrudentSettings(s.last.Settings)
		}
		return d, ErrExpired
	}
	d := Decision{Config: sc}
	if s.hasLast && sshChanged(s.last.Settings.SSHGate, sc.Settings.SSHGate) {
		wait := DefaultRevert
		if sc.SSHGateRevertAfter != "" {
			if parsed, err := time.ParseDuration(sc.SSHGateRevertAfter); err == nil && parsed > 0 {
				wait = parsed
			}
		}
		s.pending = &sshPending{
			Previous: cloneGate(s.last.Settings.SSHGate),
			Applied:  cloneGate(sc.Settings.SSHGate),
			Deadline: now.Add(wait),
		}
		d.SSHChanged = true
		d.RevertAt = s.pending.Deadline
		_ = s.savePending()
	}
	s.last, s.hasLast = sc, true
	if err := s.saveLast(); err != nil {
		return d, err
	}
	return d, nil
}

// Unreachable is called when Drover cannot be reached. The last good
// config is kept. If it has expired, the decision is prudent.
func (s *Store) Unreachable() Decision {
	now := s.now()
	d := Decision{Reason: "unreachable"}
	if !s.hasLast {
		d.Reason = "unreachable (no last good config)"
		return d
	}
	d.Config = s.last
	if expired(s.last, now) {
		d.Prudent = true
		d.Config.Settings = PrudentSettings(s.last.Settings)
		d.Reason = "unreachable, last good expired (prudent mode)"
	}
	return d
}

// TickRevert reverts ssh_gate when the local timer fires and no one
// confirmed. Independent of Drover.
func (s *Store) TickRevert(now time.Time) (reverted *SSHGate, did bool) {
	if s.pending == nil || s.pending.Confirmed {
		return nil, false
	}
	if now.Before(s.pending.Deadline) {
		return nil, false
	}
	prev := cloneGate(s.pending.Previous)
	s.pending = nil
	_ = s.savePending()
	if s.hasLast {
		s.last.Settings.SSHGate = cloneGate(prev)
		_ = s.saveLast()
	}
	return prev, true
}

// ConfirmSSH marks the pending ssh_gate change as confirmed, so the
// local timer will not revert it.
func (s *Store) ConfirmSSH() {
	if s.pending == nil {
		return
	}
	s.pending.Confirmed = true
	_ = s.savePending()
}

// DiscardPending drops a confirm-or-revert timer without changing ssh_gate.
func (s *Store) DiscardPending() {
	if s.pending == nil {
		return
	}
	s.pending = nil
	_ = s.savePending()
}

// PendingSSH reports whether a revert timer is running.
func (s *Store) PendingSSH() (*sshPending, bool) {
	if s.pending == nil || s.pending.Confirmed {
		return nil, false
	}
	return s.pending, true
}

// PrudentSettings tightens caps and freezes ssh_gate at the last good
// value (no ssh_gate changes). A pause in force stays in force: slow mode
// only protects, so a cut link must not lift it.
func PrudentSettings(last Settings) Settings {
	out := last
	cpm := PrudentChallengesPerMinute
	inv := PrudentMaxInvoicesPerMinute
	pend := PrudentMaxPendingInvoices
	if out.ChallengesPerMinute == nil || *out.ChallengesPerMinute > cpm {
		out.ChallengesPerMinute = &cpm
	}
	if out.MaxInvoicesPerMinute == nil || *out.MaxInvoicesPerMinute > inv {
		out.MaxInvoicesPerMinute = &inv
	}
	if out.MaxPendingInvoices == nil || *out.MaxPendingInvoices > pend {
		out.MaxPendingInvoices = &pend
	}
	// ssh_gate is left as in last (no changes applied).
	return out
}

func expired(sc SignedConfig, now time.Time) bool {
	if sc.ExpiresAt.IsZero() {
		return false
	}
	return !now.Before(sc.ExpiresAt)
}

func sshChanged(a, b *SSHGate) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) != string(bb)
}

func cloneGate(g *SSHGate) *SSHGate {
	if g == nil {
		return nil
	}
	c := *g
	if g.Price != nil {
		p := *g.Price
		c.Price = &p
	}
	return &c
}
