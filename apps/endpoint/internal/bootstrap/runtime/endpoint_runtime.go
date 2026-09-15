package runtime

import (
	"fmt"
	"time"

	contractmapper "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/contracts"
	eventadapter "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/sensor/tetragon"
	telemetryadapter "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/telemetry"
	applicationpipeline "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/application/pipeline"
	domainprocess "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/process"
	"github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/ports"
	dataplanecontract "github.com/sysarmor/sysarmor-next-project/packages/contracts/dataplane"
	dataplanev1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/dataplane/v1"
	signalv1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/signal/v1"
	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

type EndpointRuntime struct {
	policy     *policyRuntime
	normalizer *eventadapter.EventNormalizer
	pipeline   *applicationpipeline.Service
	batches    *telemetryadapter.BatchBuilder
}

func NewEndpointRuntime(policy *policyRuntime, normalizer *eventadapter.EventNormalizer, batches *telemetryadapter.BatchBuilder, learning ports.ProfileDetector, profiles *domainprocess.Profiles) *EndpointRuntime {
	rules := applicationpipeline.NewDetectorSet(&runtimeDetector{policy: policy})
	policyLearning := &policyProfileDetector{policy: policy, delegate: learning}
	return &EndpointRuntime{policy: policy, normalizer: normalizer, pipeline: applicationpipeline.New(rules, policyLearning, profiles), batches: batches}
}

func (r *EndpointRuntime) ProcessEvent(ev contract.EventEnvelope) (*dataplanev1.DataBatch, error) {
	if r == nil || r.policy == nil || r.normalizer == nil || r.batches == nil {
		return nil, fmt.Errorf("endpoint runtime is not initialized")
	}
	if ev.SensorEvent == nil {
		return nil, fmt.Errorf("sensor event is nil")
	}
	if ev.SensorEvent.RawRef == "" {
		ev.SensorEvent.RawRef = ev.RawRef
	}
	domainEvent := r.normalizer.NormalizeDomain(ev.SensorEvent)
	result, err := r.pipeline.Process(domainEvent, r.policy.policyLabels())
	if err != nil {
		return nil, err
	}
	canonical := contractmapper.CanonicalEvent(result.Event)
	signals := make([]*signalv1.Signal, 0, len(result.Signals))
	for _, signal := range result.Signals {
		signals = append(signals, contractmapper.Signal(*signal))
	}
	batch := r.batches.ForEvent(time.Now().UTC(), canonical, signals)
	candidates := dataplanecontract.CountModelCandidates(batch)
	r.policy.telemetry.candidateLifecycle.RecordCreated(candidates)
	if err := dataplanecontract.ValidateCandidateReferences(batch); err != nil {
		r.policy.telemetry.candidateLifecycle.RecordContractRejected(candidates)
		return nil, fmt.Errorf("build endpoint data batch: %w", err)
	}
	return batch, nil
}

func (r *EndpointRuntime) ProcessSignals(signals []*signalv1.Signal) (*dataplanev1.DataBatch, error) {
	if r == nil || r.policy == nil || r.batches == nil {
		return nil, fmt.Errorf("endpoint runtime is not initialized")
	}
	batch := r.batches.ForSignals(time.Now().UTC(), signals)
	candidates := dataplanecontract.CountModelCandidates(batch)
	r.policy.telemetry.candidateLifecycle.RecordCreated(candidates)
	if err := dataplanecontract.ValidateCandidateReferences(batch); err != nil {
		r.policy.telemetry.candidateLifecycle.RecordContractRejected(candidates)
		return nil, fmt.Errorf("build endpoint signal batch: %w", err)
	}
	return batch, nil
}
