package windowsetw

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	sensorv1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/sensor/v1"
)

type rawRecord map[string]json.RawMessage

func (raw rawRecord) string(name string) string {
	value := raw[name]
	if len(value) == 0 || string(value) == "null" {
		return ""
	}
	var result string
	if json.Unmarshal(value, &result) == nil {
		return result
	}
	return strings.Trim(string(value), string([]byte{34}))
}

func (raw rawRecord) uint(name string) uint32 {
	value := raw[name]
	if len(value) == 0 {
		return 0
	}
	var number uint64
	if json.Unmarshal(value, &number) == nil {
		return uint32(number)
	}
	parsed, _ := strconv.ParseUint(strings.Trim(string(value), string([]byte{34})), 10, 32)
	return uint32(parsed)
}

func (raw rawRecord) message() rawRecord {
	var message rawRecord
	_ = json.Unmarshal(raw["message"], &message)
	return message
}

func (b *Backend) mapLine(line []byte, source string, offset int64) (*sensorv1.SensorEvent, time.Time, bool, error) {
	var raw rawRecord
	if err := json.Unmarshal(line, &raw); err != nil {
		return nil, time.Time{}, false, fmt.Errorf("decode ETW JSONL: %w", err)
	}
	if raw.string("event_type") != "etw" || raw.string("data_source") != "etw_windows" {
		return nil, time.Time{}, false, nil
	}
	at, err := time.Parse(time.RFC3339Nano, raw.string("timestamp"))
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("parse ETW timestamp: %w", err)
	}
	message := raw.message()
	behavior := strings.TrimSpace(raw.string("behavior"))
	if behavior == "" {
		behavior = behaviorForEvent(message.string("EventName"))
	}
	if !b.acceptsBehavior(behavior) {
		return nil, at, false, nil
	}
	pid := message.uint("ProcessID")
	ppid := message.uint("ParentID")
	startTime := uint64(at.UnixNano())
	binary := message.string("ImageFileName")
	if binary == "" {
		binary = message.string("ProcessName")
	}
	commandLine := message.string("CommandLine")
	unique := message.string("UniqueProcessKey")
	eventName := message.string("EventName")

	b.mu.Lock()
	info, found := b.processes[pid]
	if eventName == "Process/Start" {
		info = processIdentity{startTimeNS: startTime, execID: processExecID(unique, pid, startTime), parentPID: ppid, binary: binary}
		if parent, ok := b.processes[ppid]; ok {
			info.parentExec = parent.execID
		}
		b.processes[pid] = info
		found = true
	} else if found {
		if info.binary != "" {
			binary = info.binary
		}
		if info.startTimeNS != 0 {
			startTime = info.startTimeNS
		}
		ppid = info.parentPID
	}
	if binary == "" {
		binary = message.string("ProcessName")
	}
	execID := processExecID(unique, pid, startTime)
	if found && info.execID != "" {
		execID = info.execID
	}
	parentExecID := info.parentExec
	if eventName == "Process/Stop" {
		delete(b.processes, pid)
	}
	b.mu.Unlock()

	proc := &sensorv1.RawProcess{
		Pid: pid, Ppid: ppid, Binary: binary, StartTimeNs: startTime,
		SensorExecId: execID, SensorParentExecId: parentExecID,
	}
	if commandLine != "" {
		proc.Argv = []string{commandLine}
		proc.ArgvBoundariesTrusted = false
	}
	object := &sensorv1.RawObject{}
	switch behavior {
	case "file.write":
		object.Path = message.string("FileName")
	case "network.connect":
		address := message.string("daddr")
		port := message.uint("dport")
		if address != "" && port != 0 {
			object.Dst = net.JoinHostPort(address, strconv.FormatUint(uint64(port), 10))
		} else if address != "" {
			object.Dst = address
		}
	case "network.accept":
		// TcpIp/Accept reports the remote peer in daddr/dport. Keep the
		// connection object pointed at that peer, matching network.connect's
		// socket-address semantics.
		address := message.string("daddr")
		port := message.uint("dport")
		if address != "" && port != 0 {
			object.Dst = net.JoinHostPort(address, strconv.FormatUint(uint64(port), 10))
		} else if address != "" {
			object.Dst = address
		}
	}
	digest := sha256.Sum256(line)
	rawRef := fmt.Sprintf("etw://%s/%s@%d#%s", raw.string("collector_id"), source, offset, hex.EncodeToString(digest[:8]))
	return &sensorv1.SensorEvent{
		MonoNs: uint64(at.UnixNano()), Proc: proc, Object: object, RawRef: rawRef, Behavior: behavior,
	}, at, true, nil
}

func behaviorForEvent(name string) string {
	switch name {
	case "Process/Start":
		return "process.exec"
	case "Process/Stop":
		return "process.exit"
	case "FileIO/Write":
		return "file.write"
	case "TcpIp/Connect":
		return "network.connect"
	case "TcpIp/Accept":
		return "network.accept"
	default:
		return ""
	}
}

func processExecID(unique string, pid uint32, start uint64) string {
	if unique != "" {
		return "windows-etw:" + strings.ToLower(unique)
	}
	return fmt.Sprintf("windows-etw:%d:%d", pid, start)
}

func (b *Backend) acceptsBehavior(behavior string) bool {
	if !supportedBehaviors[behavior] {
		return false
	}
	intent := b.currentIntent()
	if len(intent.Behaviors) == 0 {
		return true
	}
	for _, requested := range intent.Behaviors {
		if strings.TrimSpace(requested) == behavior {
			return true
		}
	}
	return false
}
