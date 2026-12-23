package windowsetw

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	domainevent "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/event"
	sensorv1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/sensor/v1"
	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

const backendName = "windows-etw"

var supportedBehaviors = map[string]bool{
	domainevent.BehaviorProcessExec:    true,
	domainevent.BehaviorProcessExit:    true,
	domainevent.BehaviorFileWrite:      true,
	domainevent.BehaviorNetworkConnect: true,
	domainevent.BehaviorNetworkAccept:  true,
}

type Backend struct {
	directory     string
	cursorPath    string
	version       string
	poll          time.Duration
	mu            sync.Mutex
	cursorMu      sync.Mutex
	intent        contract.CollectionIntent
	processes     map[uint32]processIdentity
	running       bool
	eventsSeen    uint64
	eventsDropped uint64
	parseErrors   uint64
	lastEventAt   time.Time
	lastError     string
	retentionGap  bool
}

type processIdentity struct {
	startTimeNS uint64
	execID      string
	parentExec  string
	parentPID   uint32
	binary      string
}

func NewBackend(directory, cursorPath, version string) *Backend {
	if strings.TrimSpace(version) == "" {
		version = "1"
	}
	if strings.TrimSpace(cursorPath) == "" {
		cursorPath = filepath.Join(directory, ".sysarmor-etw-cursor.json")
	}
	return &Backend{
		directory: filepath.Clean(directory), cursorPath: filepath.Clean(cursorPath),
		version: version, poll: 250 * time.Millisecond, processes: make(map[uint32]processIdentity),
	}
}

func (b *Backend) Capability(context.Context) (contract.Capability, error) {
	if strings.TrimSpace(b.directory) == "" || !filepath.IsAbs(b.directory) {
		return contract.Capability{}, fmt.Errorf("windows-etw directory must be an absolute path")
	}
	if _, err := os.Stat(b.directory); err != nil {
		return contract.Capability{}, fmt.Errorf("windows-etw directory is unavailable: %w", err)
	}
	fields := []string{"event.id", "event.behavior", "process.pid", "process.binary", "process.argv", "process.uid", "process.stable_id", "parent.stable_id", "lineage_id", "scope.type", "scope.selector", "object.file_path", "object.socket_addr"}
	networkFields := append(append([]string(nil), fields...), "socket", "socket.addr", "socket.port")
	capabilities := []contract.CollectionBehaviorCapability{
		{Behavior: domainevent.BehaviorProcessExec, SensorMapping: "windows-etw:Process/Start", Fields: append([]string(nil), fields...)},
		{Behavior: domainevent.BehaviorProcessExit, SensorMapping: "windows-etw:Process/Stop", Fields: append([]string(nil), fields...)},
		{Behavior: domainevent.BehaviorFileWrite, SensorMapping: "windows-etw:FileIO/Write", Fields: append([]string(nil), fields...)},
		{Behavior: domainevent.BehaviorNetworkConnect, SensorMapping: "windows-etw:TcpIp/Connect", Fields: networkFields},
		{Behavior: domainevent.BehaviorNetworkAccept, SensorMapping: "windows-etw:TcpIp/Accept", Fields: networkFields},
	}
	return contract.Capability{Backend: backendName, Version: b.version, SupportsExec: true, SupportsConnect: true, SupportsFile: true, SupportsHealth: true, Collection: capabilities}, nil
}

func (b *Backend) Apply(_ context.Context, intent contract.CollectionIntent) (contract.ApplyResult, error) {
	normalized, err := intent.NormalizeScope()
	if err != nil {
		return contract.ApplyResult{}, err
	}
	if normalized.ScopeType != "host" {
		return contract.ApplyResult{}, fmt.Errorf("windows-etw sensor supports only host scope")
	}
	b.mu.Lock()
	b.intent = normalized
	b.mu.Unlock()
	return contract.ApplyResult{State: contract.ApplyStateApplied}, nil
}

func (b *Backend) Subscribe(ctx context.Context, _ contract.CollectionIntent) (<-chan contract.EventEnvelope, error) {
	if strings.TrimSpace(b.directory) == "" || !filepath.IsAbs(b.directory) {
		return nil, fmt.Errorf("windows-etw directory must be an absolute path")
	}
	if err := os.MkdirAll(b.directory, 0o700); err != nil {
		return nil, fmt.Errorf("create windows-etw directory: %w", err)
	}
	b.mu.Lock()
	if b.running {
		b.mu.Unlock()
		return nil, fmt.Errorf("windows-etw subscription is already running")
	}
	b.running = true
	if !b.retentionGap {
		b.lastError = ""
	}
	b.mu.Unlock()
	out := make(chan contract.EventEnvelope, 256)
	go b.readLoop(ctx, out)
	return out, nil
}

func (b *Backend) Enforce(_ context.Context, cmd contract.EnforcementCmd) (contract.EnforcementAck, error) {
	return contract.UnsupportedAck(cmd, "windows-etw is observe-only"), nil
}

func (b *Backend) Health(context.Context) (contract.Health, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return contract.Health{
		Backend: backendName, Running: b.running, Installed: strings.TrimSpace(b.directory) != "",
		Version: b.version, PolicyLoaded: b.running, EventsSeen: b.eventsSeen, EventsDropped: b.eventsDropped,
		ParseErrors: b.parseErrors, LastEventAt: b.lastEventAt, LastError: b.lastError,
	}, nil
}

func (b *Backend) setError(err error) {
	b.mu.Lock()
	b.lastError = err.Error()
	b.running = false
	b.mu.Unlock()
}

func (b *Backend) recordRetentionGap(missingFile string, offset int64, resumeFile string) {
	b.mu.Lock()
	b.retentionGap = true
	b.lastError = fmt.Sprintf("ETW retention gap at %s offset %d; resumed at %s", missingFile, offset, resumeFile)
	b.mu.Unlock()
}

func (b *Backend) recordParseError() {
	b.mu.Lock()
	b.parseErrors++
	b.mu.Unlock()
}

func (b *Backend) recordEvent(at time.Time) {
	b.mu.Lock()
	b.eventsSeen++
	b.lastEventAt = at
	if !b.retentionGap {
		b.lastError = ""
	}
	b.mu.Unlock()
}

func (b *Backend) currentIntent() contract.CollectionIntent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.intent
}

func (b *Backend) emit(ctx context.Context, out chan<- contract.EventEnvelope, event *sensorv1.SensorEvent, at time.Time) bool {
	select {
	case <-ctx.Done():
		return false
	case out <- contract.EventEnvelope{SensorEvent: event, RawRef: event.GetRawRef(), ReceivedAt: time.Now().UTC()}:
		b.recordEvent(at)
		return true
	}
}
