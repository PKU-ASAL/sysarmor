package tetragon

import (
	domainevent "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/event"
	domainprocess "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/process"
	sensorv1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/sensor/v1"
)

func rawProcess(proc tetragonProcess, ppid uint32, parentExecID, fallbackTime string) *sensorv1.RawProcess {
	return &sensorv1.RawProcess{
		Pid: proc.PID, Ppid: ppid, Binary: proc.Binary, Argv: argv(proc.Binary, proc.Arguments),
		ArgvBoundariesTrusted: argvBoundariesTrusted(proc.Arguments), Uid: proc.UID,
		StartTimeNs: monotonicishNS(proc.StartTime, fallbackTime), Cgroup: proc.Docker,
		SensorExecId: proc.ExecID, SensorParentExecId: parentExecID,
	}
}

func observedParent(proc, parent tetragonProcess, parentExecID string) *sensorv1.RawProcess {
	if parentExecID == "" || parent.ExecID != parentExecID || parent.ExecID == proc.ExecID {
		return nil
	}
	ancestorExecID := parent.ParentExecID
	if startsNewPayloadLineage(parent) {
		ancestorExecID = ""
	}
	// The parent start time must be observed, rather than filled with event time.
	return rawProcess(parent, 0, ancestorExecID, "")
}

func (normalizer *EventNormalizer) rememberObservedParent(raw *sensorv1.SensorEvent, hostID string) {
	parent, child := raw.GetObservedParent(), raw.GetProc()
	if parent == nil || child == nil || parent.GetSensorExecId() == "" ||
		parent.GetSensorExecId() != child.GetSensorParentExecId() || parent.GetSensorExecId() == child.GetSensorExecId() ||
		parent.GetPid() == 0 || parent.GetBinary() == "" || parent.GetStartTimeNs() == 0 ||
		parent.GetStartTimeNs() > raw.GetMonoNs() ||
		child.GetStartTimeNs() != 0 && parent.GetStartTimeNs() > child.GetStartTimeNs() {
		return
	}
	// Context seeds identity only; Observe remains driven by actual behavior events.
	normalizer.profiles.RememberIdentity(domainprocess.IdentityObservation{
		HostID: hostID, ParentSensorExecID: parent.GetSensorParentExecId(), OccurredAtNS: raw.GetMonoNs(),
		Process: domainProcess(parent, hostID),
	})
}

func domainProcess(value *sensorv1.RawProcess, hostID string) domainevent.Process {
	stableID := domainevent.StableProcessID(hostID, value.GetPid(), value.GetStartTimeNs())
	if value.GetSensorExecId() != "" {
		stableID = domainevent.SensorProcessID(hostID, value.GetSensorExecId())
	}
	return domainevent.Process{
		StableID: stableID, SensorExecID: value.GetSensorExecId(), PID: value.GetPid(), PPID: value.GetPpid(),
		Binary: cleanBinary(value.GetBinary()), Argv: append([]string(nil), value.GetArgv()...), UID: value.GetUid(),
		StartTimeNS: value.GetStartTimeNs(), ArgvBoundariesTrusted: value.GetArgvBoundariesTrusted(),
	}
}
