package tetragon

import (
	"context"
	"fmt"
	"time"

	tetragonpb "github.com/cilium/tetragon/api/v1/tetragon"
	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

func (b *Backend) subscribeManagedGRPCDynamic(ctx context.Context, stopSensor func()) (<-chan contract.EventEnvelope, error) {
	dialCtx, dialCancel := context.WithTimeout(ctx, 30*time.Second)
	defer dialCancel()
	conn, err := dialTetragonGRPC(dialCtx, firstNonEmpty(b.ServerAddress, defaultTetragonServerAddress))
	if err != nil {
		stopSensor()
		b.setError(err)
		return nil, err
	}
	client := tetragonpb.NewFineGuidanceSensorsClient(conn)
	intent, changed := b.intentSnapshot()
	streamCtx, streamCancel := context.WithCancel(ctx)
	stream, err := client.GetEvents(streamCtx, &tetragonpb.GetEventsRequest{AllowList: managedGRPCAllowList(intent)})
	if err != nil {
		streamCancel()
		_ = conn.Close()
		stopSensor()
		b.setError(err)
		return nil, err
	}

	b.mu.Lock()
	b.policyLoaded = true
	b.running = true
	b.lastError = ""
	b.mu.Unlock()

	out := make(chan contract.EventEnvelope)
	go func() {
		defer close(out)
		defer b.setRunning(false)
		defer b.cleanupRuntimePolicy()
		defer stopSensor()
		defer conn.Close()
		defer func() { streamCancel() }()

		for {
			watcherDone := make(chan struct{})
			currentCancel := streamCancel
			currentChanged := changed
			go func() {
				select {
				case <-currentChanged:
					currentCancel()
				case <-ctx.Done():
					currentCancel()
				case <-watcherDone:
				}
			}()

			reconnect := false
			for {
				resp, recvErr := stream.Recv()
				if recvErr != nil {
					currentCancel()
					if ctx.Err() != nil {
						close(watcherDone)
						return
					}
					select {
					case <-currentChanged:
						reconnect = true
					default:
						if !isBenignGRPCEventSourceError(recvErr) {
							b.setError(recvErr)
						}
						close(watcherDone)
						return
					}
					break
				}

				events, ok := eventsFromGRPCResponse(resp)
				if !ok {
					b.incParseError(fmt.Errorf("unrecognized tetragon grpc event"))
					continue
				}
				rawRef := rawRefForProto(resp)
				for _, event := range events {
					if !b.matchesIntentEvent(event) || !b.matchesScope(event) {
						continue
					}
					if event.RawRef == "" {
						event.RawRef = rawRef
					}
					ev := contract.EventEnvelope{
						SensorEvent: event,
						RawRef:      event.GetRawRef(),
						ReceivedAt:  time.Now().UTC(),
					}
					select {
					case <-ctx.Done():
						close(watcherDone)
						currentCancel()
						return
					case out <- ev:
						b.incEvent(ev.ReceivedAt)
					}
				}
			}
			close(watcherDone)
			if !reconnect {
				return
			}

			intent, changed = b.intentSnapshot()
			for {
				nextCtx, nextCancel := context.WithCancel(ctx)
				nextStream, openErr := client.GetEvents(nextCtx, &tetragonpb.GetEventsRequest{AllowList: managedGRPCAllowList(intent)})
				if openErr == nil {
					streamCtx, streamCancel = nextCtx, nextCancel
					stream = nextStream
					b.mu.Lock()
					b.policyLoaded = true
					b.running = true
					b.lastError = ""
					b.mu.Unlock()
					break
				}
				nextCancel()
				if ctx.Err() != nil {
					return
				}
				b.setError(fmt.Errorf("restart Tetragon event stream: %w", openErr))
				timer := time.NewTimer(500 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-changed:
					timer.Stop()
					intent, changed = b.intentSnapshot()
				case <-timer.C:
				}
			}
		}
	}()
	return out, nil
}
