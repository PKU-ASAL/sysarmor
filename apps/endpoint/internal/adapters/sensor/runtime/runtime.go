package runtime

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

type Runtime interface {
	Probe(ctx context.Context) (contract.Capability, error)
	Apply(ctx context.Context, intent contract.CollectionIntent) (contract.ApplyResult, error)
	Subscribe(ctx context.Context) (<-chan contract.EventEnvelope, error)
	Enforce(ctx context.Context, cmd contract.EnforcementCmd) (contract.EnforcementAck, error)
	Health(ctx context.Context) (contract.Health, error)
	Stop(ctx context.Context) error
}

type Manager struct {
	sensor contract.Sensor

	mu           sync.Mutex
	intent       contract.CollectionIntent
	applied      bool
	subscription *subscription
	eventsSeen   atomic.Uint64
}

type subscription struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func New(sensor contract.Sensor) *Manager {
	return &Manager{sensor: sensor}
}

func (m *Manager) Probe(ctx context.Context) (contract.Capability, error) {
	if m.sensor == nil {
		return contract.Capability{}, fmt.Errorf("sensor is nil")
	}
	return m.sensor.Capability(ctx)
}

func (m *Manager) Apply(ctx context.Context, intent contract.CollectionIntent) (contract.ApplyResult, error) {
	if m.sensor == nil {
		return contract.ApplyResult{}, fmt.Errorf("sensor is nil")
	}
	normalized, err := intent.NormalizeScope()
	if err != nil {
		return contract.ApplyResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	result, applyErr := m.sensor.Apply(ctx, normalized)
	if applyErr != nil {
		return contract.ApplyResult{}, applyErr
	}
	m.intent = normalized
	m.applied = true
	return result, nil
}

func (m *Manager) Subscribe(ctx context.Context) (<-chan contract.EventEnvelope, error) {
	if m.sensor == nil {
		return nil, fmt.Errorf("sensor is nil")
	}
	m.mu.Lock()
	if !m.applied {
		m.mu.Unlock()
		return nil, fmt.Errorf("collection intent has not been applied")
	}
	if m.subscription != nil {
		select {
		case <-m.subscription.done:
		default:
			m.mu.Unlock()
			return nil, fmt.Errorf("sensor subscription is still active or cleaning up")
		}
	}
	intent := m.intent
	subCtx, cancel := context.WithCancel(ctx)
	sub := &subscription{cancel: cancel, done: make(chan struct{})}
	m.subscription = sub
	m.mu.Unlock()

	in, err := m.sensor.Subscribe(subCtx, intent)
	if err != nil {
		cancel()
		sub.err = errors.Join(err, m.cleanupError())
		close(sub.done)
		return nil, sub.err
	}
	out := make(chan contract.EventEnvelope)
	go m.forwardSubscription(subCtx, sub, in, out)
	return out, nil
}

func (m *Manager) forwardSubscription(subCtx context.Context, sub *subscription, in <-chan contract.EventEnvelope, out chan<- contract.EventEnvelope) {
	defer close(out)
	defer func() {
		sub.err = m.cleanupError()
		sub.cancel()
		close(sub.done)
	}()
	for {
		select {
		case <-subCtx.Done():
			drainEventStream(in)
			return
		case ev, ok := <-in:
			if !ok {
				return
			}
			if ev.ReceivedAt.IsZero() {
				ev.ReceivedAt = time.Now().UTC()
			}
			m.eventsSeen.Add(1)
			select {
			case out <- ev:
			case <-subCtx.Done():
				drainEventStream(in)
				return
			}
		}
	}
}

func (m *Manager) cleanupError() error {
	if reporter, ok := m.sensor.(interface{ CleanupError() error }); ok {
		return reporter.CleanupError()
	}
	return nil
}

func drainEventStream(events <-chan contract.EventEnvelope) {
	for range events {
	}
}

func (m *Manager) Enforce(ctx context.Context, cmd contract.EnforcementCmd) (contract.EnforcementAck, error) {
	if m.sensor == nil {
		return contract.EnforcementAck{}, fmt.Errorf("sensor is nil")
	}
	return m.sensor.Enforce(ctx, cmd)
}

func (m *Manager) Health(ctx context.Context) (contract.Health, error) {
	if m.sensor == nil {
		return contract.Health{}, fmt.Errorf("sensor is nil")
	}
	health, err := m.sensor.Health(ctx)
	if err != nil {
		return contract.Health{}, err
	}
	if health.EventsSeen == 0 {
		health.EventsSeen = m.eventsSeen.Load()
	}
	return health, nil
}

func (m *Manager) Stop(ctx context.Context) error {
	m.mu.Lock()
	sub := m.subscription
	m.mu.Unlock()
	if sub == nil {
		return nil
	}
	sub.cancel()
	select {
	case <-sub.done:
		return sub.err
	default:
	}
	select {
	case <-sub.done:
		return sub.err
	case <-ctx.Done():
		return ctx.Err()
	}
}
