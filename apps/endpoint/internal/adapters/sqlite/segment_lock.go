package sqlite

import (
	"context"
	"sync"
)

type segmentMutex struct {
	once  sync.Once
	token chan struct{}
}

func (m *segmentMutex) initialize() {
	m.once.Do(func() {
		m.token = make(chan struct{}, 1)
		m.token <- struct{}{}
	})
}

func (m *segmentMutex) Lock() {
	m.initialize()
	<-m.token
}

func (m *segmentMutex) LockContext(ctx context.Context) error {
	m.initialize()
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.token:
		if err := ctx.Err(); err != nil {
			m.Unlock()
			return err
		}
		return nil
	}
}

func (m *segmentMutex) Unlock() { m.token <- struct{}{} }
