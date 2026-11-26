package windowsetw

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

func TestMapLineNormalizesETWProcessAndFileEvents(t *testing.T) {
	backend := NewBackend(t.TempDir(), filepath.Join(t.TempDir(), "cursor.json"), "test")
	start := []byte(`{"collector_id":"etw-test","event_type":"etw","data_source":"etw_windows","timestamp":"2026-10-20T00:00:00Z","behavior":"process.exec","message":{"EventName":"Process/Start","ProcessID":100,"ParentID":10,"ProcessName":"powershell.exe","ImageFileName":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -File test.ps1","UniqueProcessKey":"ABC"}}`)
	created, _, emit, err := backend.mapLine(start, "events-test.jsonl", 0)
	if err != nil || !emit {
		t.Fatalf("map process start: emit=%v err=%v", emit, err)
	}
	if created.GetProc().GetPid() != 100 || created.GetProc().GetSensorExecId() != "windows-etw:abc" || created.GetBehavior() != "process.exec" {
		t.Fatalf("unexpected process event: %+v", created)
	}
	if created.GetProc().GetArgvBoundariesTrusted() {
		t.Fatal("ETW command line boundaries must be marked untrusted")
	}

	write := []byte(`{"collector_id":"etw-test","event_type":"etw","data_source":"etw_windows","timestamp":"2026-10-20T00:00:01Z","behavior":"file.write","message":{"EventName":"FileIO/Write","ProcessID":100,"ProcessName":"powershell.exe","FileName":"C:\\Temp\\flag.txt"}}`)
	written, _, emit, err := backend.mapLine(write, "events-test.jsonl", int64(len(start)))
	if err != nil || !emit {
		t.Fatalf("map file write: emit=%v err=%v", emit, err)
	}
	if written.GetProc().GetSensorExecId() != created.GetProc().GetSensorExecId() {
		t.Fatalf("process identity changed: start=%q write=%q", created.GetProc().GetSensorExecId(), written.GetProc().GetSensorExecId())
	}
	if written.GetObject().GetPath() != `C:\Temp\flag.txt` {
		t.Fatalf("file path=%q", written.GetObject().GetPath())
	}
}

func TestMapLineNormalizesETWNetworkAccept(t *testing.T) {
	directory := t.TempDir()
	backend := NewBackend(directory, filepath.Join(directory, "cursor.json"), "test")
	if _, err := backend.Apply(context.Background(), contract.CollectionIntent{ScopeType: "host", Behaviors: []string{"network.accept"}}); err != nil {
		t.Fatal(err)
	}
	line := []byte(`{"collector_id":"etw-test","event_type":"etw","data_source":"etw_windows","timestamp":"2026-10-27T00:00:00Z","message":{"EventName":"TcpIp/Accept","ProcessID":788,"ProcessName":"lsass","saddr":"172.30.246.10","sport":389,"daddr":"172.30.246.2","dport":53500}}`)
	event, _, emit, err := backend.mapLine(line, "events-test.jsonl", 0)
	if err != nil || !emit {
		t.Fatalf("map TCP accept: emit=%v err=%v", emit, err)
	}
	if event.GetBehavior() != "network.accept" {
		t.Fatalf("behavior=%q, want network.accept", event.GetBehavior())
	}
	if got := event.GetObject().GetDst(); got != "172.30.246.2:53500" {
		t.Fatalf("accepted peer endpoint=%q, want 172.30.246.2:53500", got)
	}
	if event.GetProc().GetBinary() != "lsass" {
		t.Fatalf("accepting process=%q, want lsass", event.GetProc().GetBinary())
	}
}

func TestCapabilityAdvertisesWindowsETWNetworkAccept(t *testing.T) {
	directory := t.TempDir()
	backend := NewBackend(directory, filepath.Join(directory, "cursor.json"), "test")
	capability, err := backend.Capability(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, behavior := range capability.Collection {
		if behavior.Behavior != "network.accept" {
			continue
		}
		if behavior.SensorMapping != "windows-etw:TcpIp/Accept" {
			t.Fatalf("network.accept mapping=%q", behavior.SensorMapping)
		}
		for _, field := range []string{"socket", "socket.addr", "socket.port"} {
			found := false
			for _, supported := range behavior.Fields {
				if supported == field {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("network.accept capability missing %q: %+v", field, behavior.Fields)
			}
		}
		return
	}
	t.Fatal("network.accept capability missing")
}

func TestTailStreamsETWEventAndPersistsCursor(t *testing.T) {
	directory := t.TempDir()
	cursorPath := filepath.Join(t.TempDir(), "cursor.json")
	line := `{"collector_id":"etw-test","event_type":"etw","data_source":"etw_windows","timestamp":"2026-10-20T00:00:00Z","behavior":"network.connect","message":{"EventName":"TcpIp/Connect","ProcessID":123,"ProcessName":"powershell.exe","daddr":"10.0.0.5","dport":445}}` + "\n"
	if err := os.WriteFile(filepath.Join(directory, "events-20261020T000000000-1-0000.jsonl"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := NewBackend(directory, cursorPath, "test")
	backend.poll = 10 * time.Millisecond
	_, err := backend.Apply(context.Background(), contract.CollectionIntent{ScopeType: "host", Behaviors: []string{"network.connect"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events, err := backend.Subscribe(ctx, contract.CollectionIntent{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case envelope := <-events:
		if envelope.SensorEvent.GetBehavior() != "network.connect" || envelope.SensorEvent.GetObject().GetDst() != "10.0.0.5:445" {
			t.Fatalf("unexpected event: %+v", envelope.SensorEvent)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the ETW event")
	}
	cancel()
	for range events {
	}
	health, err := backend.Health(context.Background())
	if err != nil || health.EventsSeen != 1 {
		t.Fatalf("health=%+v err=%v", health, err)
	}
	cursor, err := os.ReadFile(cursorPath)
	if err != nil || !strings.Contains(string(cursor), "events-20261020T000000000-1-0000.jsonl") || !strings.Contains(string(cursor), "\"Offset\":") {
		t.Fatalf("cursor=%s err=%v", cursor, err)
	}
}

func TestTailRecoversWhenCursorSegmentWasRotated(t *testing.T) {
	directory := t.TempDir()
	cursorPath := filepath.Join(t.TempDir(), "cursor.json")
	line := `{"collector_id":"etw-test","event_type":"etw","data_source":"etw_windows","timestamp":"2026-10-20T00:00:00Z","behavior":"network.connect","message":{"EventName":"TcpIp/Connect","ProcessID":123,"ProcessName":"powershell.exe","daddr":"10.0.0.5","dport":445}}` + "\n"
	retained := "events-20261020T000001000-1-0002.jsonl"
	if err := os.WriteFile(filepath.Join(directory, retained), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := NewBackend(directory, cursorPath, "test")
	backend.poll = 10 * time.Millisecond
	if err := backend.saveCursor(cursorState{File: "events-20261020T000000000-1-0001.jsonl", Offset: 128}); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Apply(context.Background(), contract.CollectionIntent{ScopeType: "host"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events, err := backend.Subscribe(ctx, contract.CollectionIntent{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case envelope, ok := <-events:
		if !ok || envelope.SensorEvent.GetBehavior() != "network.connect" {
			t.Fatalf("unexpected recovered stream event: ok=%v envelope=%+v", ok, envelope)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for event after recovering ETW retention gap")
	}
	health, err := backend.Health(context.Background())
	if err != nil || !health.Running || health.EventsSeen != 1 || !strings.Contains(health.LastError, "ETW retention gap") {
		t.Fatalf("recovered stream health=%+v err=%v", health, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var cursor cursorState
	for time.Now().Before(deadline) {
		cursor, err = backend.loadCursor()
		if err != nil {
			t.Fatalf("load recovered cursor: %v", err)
		}
		if cursor.File == retained && cursor.Offset > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cursor.File != retained || cursor.Offset <= 0 {
		t.Fatalf("recovered cursor=%+v", cursor)
	}
	cancel()
	for range events {
	}
}

func TestSubscribeRejectsConcurrentStreamAndCanRestart(t *testing.T) {
	backend := NewBackend(t.TempDir(), filepath.Join(t.TempDir(), "cursor.json"), "test")
	backend.poll = 10 * time.Millisecond
	if _, err := backend.Apply(context.Background(), contract.CollectionIntent{ScopeType: "host"}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	first, err := backend.Subscribe(ctx, contract.CollectionIntent{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Subscribe(ctx, contract.CollectionIntent{}); err == nil {
		t.Fatal("second active subscription was accepted")
	}
	cancel()
	select {
	case _, ok := <-first:
		if ok {
			t.Fatal("unexpected ETW event")
		}
	case <-time.After(time.Second):
		t.Fatal("first subscription did not stop")
	}

	restartCtx, cancelRestart := context.WithCancel(context.Background())
	defer cancelRestart()
	second, err := backend.Subscribe(restartCtx, contract.CollectionIntent{})
	if err != nil {
		t.Fatalf("subscription after stop: %v", err)
	}
	cancelRestart()
	for range second {
	}
}

func TestSaveCursorConcurrentWritesAreAtomic(t *testing.T) {
	dir := t.TempDir()
	backend := NewBackend(dir, filepath.Join(dir, "cursor.json"), "test")
	const writers = 64
	start := make(chan struct{})
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs <- backend.saveCursor(cursorState{File: fmt.Sprintf("events-%03d.jsonl", i), Offset: int64(i), EOF: i%2 == 0})
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("save cursor: %v", err)
		}
	}

	data, err := os.ReadFile(backend.cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	var cursor cursorState
	if err := json.Unmarshal(data, &cursor); err != nil {
		t.Fatalf("cursor is not valid JSON: %v", err)
	}
	if cursor.File == "" || cursor.Offset < 0 {
		t.Fatalf("invalid cursor after concurrent saves: %+v", cursor)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Errorf("temporary cursor file was left behind: %s", entry.Name())
		}
	}
}

func TestCapabilityAdvertisesProcessLineageField(t *testing.T) {
	directory := t.TempDir()
	backend := NewBackend(directory, filepath.Join(directory, "cursor.json"), "test")
	capability, err := backend.Capability(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, behavior := range capability.Collection {
		if behavior.Behavior != "process.exec" {
			continue
		}
		for _, field := range behavior.Fields {
			if field == "lineage_id" {
				return
			}
		}
		t.Fatalf("process.exec capability does not include lineage_id: %+v", behavior.Fields)
	}
	t.Fatal("process.exec capability missing")
}

func TestCapabilityAdvertisesCanonicalETWNetworkFields(t *testing.T) {
	directory := t.TempDir()
	backend := NewBackend(directory, filepath.Join(directory, "cursor.json"), "test")
	capability, err := backend.Capability(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"socket", "socket.addr", "socket.port"} {
		found := false
		for _, behavior := range capability.Collection {
			if behavior.Behavior != "network.connect" {
				continue
			}
			for _, supported := range behavior.Fields {
				if supported == field {
					found = true
					break
				}
			}
		}
		if !found {
			t.Fatalf("network.connect capability does not include %q: %+v", field, capability.Collection)
		}
	}
}

func TestTailSkipsTruncatedRotatedSegmentAndResumes(t *testing.T) {
	directory := t.TempDir()
	cursorPath := filepath.Join(t.TempDir(), "cursor.json")
	stale := "events-20261020T000000000-1-0000.jsonl"
	current := "events-20261020T000001000-1-0001.jsonl"
	if err := os.WriteFile(filepath.Join(directory, stale), []byte(`{"collector_id":"etw-test","event_type":"etw"`), 0o600); err != nil {
		t.Fatal(err)
	}
	line := `{"collector_id":"etw-test","event_type":"etw","data_source":"etw_windows","timestamp":"2026-10-20T00:00:01Z","behavior":"network.connect","message":{"EventName":"TcpIp/Connect","ProcessID":123,"ProcessName":"powershell.exe","daddr":"10.0.0.5","dport":445}}` + "\n"
	if err := os.WriteFile(filepath.Join(directory, current), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := NewBackend(directory, cursorPath, "test")
	backend.poll = 10 * time.Millisecond
	if err := backend.saveCursor(cursorState{File: stale, Offset: 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Apply(context.Background(), contract.CollectionIntent{ScopeType: "host", Behaviors: []string{"network.connect"}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events, err := backend.Subscribe(ctx, contract.CollectionIntent{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case envelope, ok := <-events:
		if !ok || envelope.SensorEvent.GetObject().GetDst() != "10.0.0.5:445" {
			cancel()
			t.Fatalf("unexpected resumed ETW event: ok=%v envelope=%+v", ok, envelope)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("ETW stream stalled on a truncated rotated segment")
	}
	health, err := backend.Health(context.Background())
	if err != nil || health.EventsSeen != 1 || health.ParseErrors != 1 {
		cancel()
		t.Fatalf("health=%+v err=%v, want one resumed event and one truncated tail", health, err)
	}
	cancel()
	for range events {
	}
}

func TestTailDrainsMultipleCompleteRecordsFromOneSegment(t *testing.T) {
	directory := t.TempDir()
	cursorPath := filepath.Join(t.TempDir(), "cursor.json")
	name := "events-20261020T000000000-1-0000.jsonl"
	line := `{"collector_id":"etw-test","event_type":"etw","data_source":"etw_windows","timestamp":"2026-10-20T00:00:01Z","behavior":"network.connect","message":{"EventName":"TcpIp/Connect","ProcessID":123,"ProcessName":"powershell.exe","daddr":"10.0.0.5","dport":445}}` + "\n"
	const count = 512
	contents := strings.Repeat(line, count)
	if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	backend := NewBackend(directory, cursorPath, "test")
	backend.poll = 10 * time.Millisecond
	if _, err := backend.Apply(context.Background(), contract.CollectionIntent{ScopeType: "host", Behaviors: []string{"network.connect"}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := backend.Subscribe(ctx, contract.CollectionIntent{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		for range events {
		}
	}()

	deadline := time.After(5 * time.Second)
	for received := 0; received < count; received++ {
		select {
		case envelope, ok := <-events:
			if !ok || envelope.SensorEvent.GetObject().GetDst() != "10.0.0.5:445" {
				t.Fatalf("unexpected ETW record %d: ok=%v envelope=%+v", received, ok, envelope)
			}
		case <-deadline:
			t.Fatalf("timed out draining one ETW segment: received=%d want=%d", received, count)
		}
	}

	deadline = time.After(2 * time.Second)
	for {
		cursor, err := backend.loadCursor()
		if err != nil {
			t.Fatal(err)
		}
		if cursor.File == name && cursor.Offset == int64(len(contents)) {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("cursor did not checkpoint the drained segment: %+v", cursor)
		case <-time.After(10 * time.Millisecond):
		}
	}
	health, err := backend.Health(context.Background())
	if err != nil || health.EventsSeen != count {
		t.Fatalf("health=%+v err=%v, want %d events", health, err, count)
	}
}
