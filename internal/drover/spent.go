package drover

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/Choffolo/spikes402/internal/persist"
)

// ErrAlreadySpent is returned when the shared store has already recorded the hash.
var ErrAlreadySpent = errors.New("drover: token already spent on another replica")

// SharedSpent wraps a local spent store and, when the client is set,
// also records a hash at Drover so two replicas cannot spend twice.
type SharedSpent struct {
	Local interface {
		Persist(persist.SpentRecord) error
	}
	Client *Client
}

// Persist writes locally and, if a client is configured, to Drover first.
// A 409 from Drover is returned so the gate does not spend the token.
// If Drover is unreachable the local store is still used (the wall keeps
// serving); a later replica that can reach Drover will still be checked.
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
			// Unreachable: fall through to the local store.
		}
	}
	if s.Local == nil {
		return nil
	}
	return s.Local.Persist(rec)
}
