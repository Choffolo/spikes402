package drover

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/Choffolo/spikes402/internal/persist"
)

// ErrAlreadySpent is returned when the shared store has already recorded the hash.
var ErrAlreadySpent = persist.ErrAlreadySpent

// ErrSpentUnreachable is returned when a shared store is configured but
// cannot be reached. Redemption must fail closed; the local store is not used.
var ErrSpentUnreachable = persist.ErrSharedUnreachable

// SharedSpent records spent-token hashes. When Client is set, the shared
// store is authoritative: an outage fails closed and the local store is
// not written. The local store is used only when no shared store is
// configured (single-replica mode).
type SharedSpent struct {
	Local interface {
		Persist(persist.SpentRecord) error
	}
	Client *Client
}

// Persist records the hash at Drover when a client is configured.
// A 409 is returned so the gate does not spend the token.
// If Drover is unreachable the call fails and the local store is left
// untouched (no fallback, no double spend if Drover comes back).
func (s *SharedSpent) Persist(rec persist.SpentRecord) error {
	if s == nil {
		return errors.New("drover: shared spent store is nil")
	}
	if s.Client != nil {
		sum := sha256.Sum256([]byte(rec.ID))
		if err := s.Client.Spend(hex.EncodeToString(sum[:])); err != nil {
			if errors.Is(err, ErrAlreadySpent) {
				return err
			}
			return fmt.Errorf("%w", ErrSpentUnreachable)
		}
		// Best-effort local cache after the shared store accepted the
		// hash. A local write error must not fail a redemption that
		// Drover already recorded (a retry would look like a double spend).
		if s.Local != nil {
			_ = s.Local.Persist(rec)
		}
		return nil
	}
	if s.Local == nil {
		return errors.New("drover: no spent store")
	}
	return s.Local.Persist(rec)
}
