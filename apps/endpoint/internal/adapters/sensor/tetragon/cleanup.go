package tetragon

import "errors"

// CleanupError is read after the subscription channel closes. The runtime manager
// snapshots it before allowing another subscription to start.
func (b *Backend) CleanupError() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cleanupErr
}

func (b *Backend) recordCleanupError(err error) {
	if err == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cleanupErr = errors.Join(b.cleanupErr, err)
	b.lastError = b.cleanupErr.Error()
}

func (b *Backend) cleanupSensor(stopSensor func()) {
	b.cleanupRuntimePolicy()
	stopSensor()
}
