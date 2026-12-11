package process

import domainevent "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/event"

// RememberIdentity fills a source-observed gap without replacing known lineage
// or treating the context as a process behavior/lifecycle transition.
func (profiles *Profiles) RememberIdentity(observation IdentityObservation) {
	if observation.Process.SensorExecID == "" {
		return
	}
	profiles.mu.Lock()
	defer profiles.mu.Unlock()
	stableID := domainevent.SensorProcessID(observation.HostID, observation.Process.SensorExecID)
	profiles.expireAnchors(observation.OccurredAtNS)
	if profiles.profiles[stableID] != nil {
		return
	}
	if _, found := profiles.anchors[stableID]; found {
		return
	}
	profiles.resolve(observation)
}
