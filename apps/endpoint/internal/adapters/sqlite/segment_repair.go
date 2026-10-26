package sqlite

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// A completed record may outlive a canceled index update. Reconcile from the
// original segment before another append, using the same recovery as Open.
func (s *Store) repairWriter(ctx context.Context) error {
	if !s.recoveryRequired {
		return nil
	}
	if s.writer != nil {
		if err := s.writer.close(); err != nil && !errors.Is(err, os.ErrClosed) {
			return fmt.Errorf("close segment before recovery: %w", err)
		}
		s.writer = nil
	}
	s.batchPositions = make(map[string]Position)
	if err := s.recoverSegments(ctx); err != nil {
		return fmt.Errorf("recover segment before append: %w", err)
	}
	s.recoveryRequired = false
	return nil
}
