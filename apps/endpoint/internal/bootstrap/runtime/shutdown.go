package runtime

import (
	"context"
	"fmt"
	"time"

	"github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/config"
	sensorruntime "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/sensor/runtime"
	telemetryadapter "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/telemetry"
	agenthealth "github.com/sysarmor/sysarmor-next-project/packages/contracts/health"
)

func (r *Coordinator) shutdownAndReport(ctx context.Context, rt sensorruntime.Runtime, bus *telemetryadapter.Bus, batcher *telemetryadapter.Batcher, sender *telemetryadapter.RuntimeSender, startedAt time.Time, cancelDataPlane func(), stopRuntime func()) error {
	stopRuntime()
	grace := shutdownDrainTimeout(r.Config)
	shutdownStarted := time.Now()
	batcher.CloseAndFlush("shutdown")
	drained := waitForSenderDrained(sender, grace)
	timedOut := !drained
	cancelDataPlane()
	joinCtx, joinCancel := context.WithTimeout(context.Background(), grace)
	joinErr := sender.Wait(joinCtx)
	joinCancel()
	elapsed := time.Since(shutdownStarted)
	batcherStats := batcher.Stats()
	stats := sender.Stats()
	if r.Out != nil {
		fmt.Fprintf(r.Out, "agent shutdown telemetry: grace=%s elapsed=%s flushed_batches=%d queued_batches=%d sent_batches=%d sent_events=%d sent_signals=%d drained=%t timeout=%t last_batcher_error=%q last_sender_error=%q\n",
			grace, elapsed.Round(time.Millisecond), batcherStats.FlushedBatches, batcherStats.QueuedBatches, stats.SentBatches, stats.SentEvents, stats.SentSignals, drained, timedOut, batcherStats.LastError, stats.LastError)
	}
	finalHealth := r.collectShutdownHealth(ctx, rt, bus, batcher, sender, startedAt)
	if r.Out != nil {
		fmt.Fprintf(r.Out, "agent final health: sensor=%s running=%t policy_loaded=%t status=%s queued_batches=%d last_data_plane_error=%q\n",
			finalHealth.Sensor.Backend, finalHealth.Sensor.Running, finalHealth.Sensor.PolicyLoaded, finalHealth.Status, finalHealth.TelemetryBatcher.QueuedBatches, finalHealth.TelemetrySender.LastError)
	}
	return shutdownDeliveryError(joinErr, timedOut, grace, batcherStats.QueuedBatches, batcherStats.DroppedBatches, stats.RejectedBatches, stats.LastError)
}

func shutdownDeliveryError(joinErr error, timedOut bool, grace time.Duration, queued, dropped, rejected uint64, lastError string) error {
	if joinErr != nil {
		return fmt.Errorf("telemetry sender join: %w", joinErr)
	}
	if timedOut {
		return fmt.Errorf("telemetry shutdown drain timed out after %s: queued_batches=%d last_sender_error=%q", grace, queued, lastError)
	}
	if dropped > 0 || rejected > 0 {
		return fmt.Errorf("telemetry shutdown delivery incomplete: dropped_batches=%d rejected_batches=%d", dropped, rejected)
	}
	return nil
}

func (r *Coordinator) collectShutdownHealth(ctx context.Context, rt sensorruntime.Runtime, bus *telemetryadapter.Bus, batcher *telemetryadapter.Batcher, sender *telemetryadapter.RuntimeSender, startedAt time.Time) agenthealth.AgentHealth {
	health := r.healthRuntime().collect(ctx, rt, bus, batcher, sender, startedAt)
	if health.Status == "ok" {
		health.Status = "degraded"
	}
	health.ObservedAt = time.Now().UTC()
	return health
}

func shutdownDrainTimeout(cfg config.Config) time.Duration {
	timeout := 5 * time.Second
	if cfg.Local.Export.RequestTimeout > 0 && cfg.Local.Export.RequestTimeout < timeout {
		timeout = cfg.Local.Export.RequestTimeout
	}
	return timeout
}

func waitForSenderDrained(sender *telemetryadapter.RuntimeSender, timeout time.Duration) bool {
	if sender == nil {
		return true
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if sender.Stats().Drained {
			return true
		}
		select {
		case <-deadline.C:
			return sender.Stats().Drained
		case <-ticker.C:
		}
	}
}
