package contracts

import (
	"testing"

	domainhealth "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/health"
)

func TestAgentHealthMapsDomainSnapshot(t *testing.T) {
	snapshot := domainhealth.Snapshot{
		Runtime: domainhealth.Runtime{
			AgentID: "agent-a", HostID: "host-a", TenantID: "tenant-a", ScopeType: "container", ScopeSelector: "c-a",
			PolicyID: "policy-a", PolicyVersion: 7, PolicyMode: "observe",
			PendingPolicy: domainhealth.PendingPolicy{Status: "pending", Source: "managed", PolicyID: "policy-b", Version: 8, Digest: "sha256:a"},
		},
		Status: domainhealth.StatusDegraded,
		Sensor: domainhealth.Sensor{Backend: "fake", Running: true, EventsSeen: 3},
		Telemetry: domainhealth.Telemetry{
			Bus:     domainhealth.Bus{EventCapacity: 16},
			Batcher: domainhealth.Batcher{QueuedBatches: 3}, Sender: domainhealth.Sender{SentBatches: 4},
			Streams: domainhealth.Streams{EventEvicted: 2},
		},
		Detection: domainhealth.Detection{
			PolicyID: "detection-a", DefaultManifestVersion: "release-v1",
			Learning: domainhealth.Learning{Status: "degraded", LastError: "invalid model bundle", Candidates: domainhealth.CandidateLifecycleHealth{
				Created: 9, Spooled: 8, GatewayAccepted: 7, ContractRejected: 1, GatewayRejected: 2,
			}, Profiles: domainhealth.ProcessProfileHealth{
				ProfileObservations: 11, FeatureUpdates: 7, LearningScoreCalls: 5,
				LifecycleOnlyObservations: 3, SuppressedCheckpoints: 6,
			}},
			CEP: domainhealth.CEP{ActiveGroups: 5, Degraded: true},
		},
	}

	got := AgentHealth(snapshot)
	if got.AgentID != "agent-a" || got.Scope.Selector != "c-a" || got.PendingPolicy.Version != 8 {
		t.Fatalf("identity/pending=%+v", got)
	}
	if got.TelemetryBus.EventCapacity != 16 || got.TelemetryBatcher.QueuedBatches != 3 || got.TelemetrySender.SentBatches != 4 {
		t.Fatalf("telemetry=%+v", got)
	}
	if got.Streams.EventEvicted != 2 {
		t.Fatalf("streams=%+v", got.Streams)
	}
	if got.Detection.DefaultManifestVersion != "release-v1" || got.CEP.ActiveGroups != 5 || !got.CEP.Degraded {
		t.Fatalf("detection=%+v cep=%+v", got.Detection, got.CEP)
	}
	if got.Detection.Learning.Status != "degraded" || got.Detection.Learning.LastError != "invalid model bundle" {
		t.Fatalf("learning health = %+v", got.Detection.Learning)
	}
	if candidates := got.Detection.Learning.Candidates; candidates.Created != 9 || candidates.Spooled != 8 ||
		candidates.GatewayAccepted != 7 || candidates.ContractRejected != 1 || candidates.GatewayRejected != 2 {
		t.Fatalf("candidate lifecycle health = %+v", candidates)
	}
	profiles := got.Detection.Learning.Profiles
	if profiles.ProfileObservations != 11 || profiles.FeatureUpdates != 7 || profiles.LearningScoreCalls != 5 ||
		profiles.LifecycleOnlyObservations != 3 || profiles.SuppressedCheckpoints != 6 {
		t.Fatalf("learning scheduling health = %+v", profiles)
	}
}
