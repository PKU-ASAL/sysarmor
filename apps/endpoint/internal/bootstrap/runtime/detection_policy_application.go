package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	detectionadapter "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/detection"
	agentpolicy "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/policy"
	agentcontrol "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/application/control"
	applicationpolicy "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/application/policy"
	detectionruntime "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/detection/runtime"
	policymodel "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/policy"
)

type detectionCandidate struct {
	detection policymodel.DetectionPolicy
	endpoint  policymodel.EndpointPolicy
	policy    policymodel.Policy
	engine    *detectionruntime.State
	report    detectionruntime.ApplyReport
}

func (c *detectionCandidate) PolicyID() string      { return c.detection.PolicyID }
func (c *detectionCandidate) PolicyVersion() uint64 { return c.detection.Version }
func (c *detectionCandidate) BuildReport() applicationpolicy.DetectionReport {
	reportJSON, _ := json.Marshal(c.report)
	message := c.report.Message
	if c.report.Status == "rejected" && len(c.report.Details) > 0 {
		message = "detection policy rejected: " + strings.Join(c.report.Details, "; ")
	}
	return applicationpolicy.DetectionReport{
		Status: c.report.Status, Message: message, Details: append([]string(nil), c.report.Details...),
		Warnings: append([]string(nil), c.report.Warnings...), ReportJSON: string(reportJSON),
	}
}

type detectionPolicyApplication struct {
	policy  *policyRuntime
	service *applicationpolicy.DetectionService
}

func newDetectionPolicyApplication(policy *policyRuntime) *detectionPolicyApplication {
	application := &detectionPolicyApplication{policy: policy}
	application.service = applicationpolicy.NewDetectionService(application, application)
	return application
}

func (a *detectionPolicyApplication) PolicyIdentity() agentcontrol.PolicyIdentity {
	identity := a.policy.management.currentIdentity()
	return agentcontrol.PolicyIdentity{TenantID: identity.TenantID, AgentID: identity.AgentID}
}

func (a *detectionPolicyApplication) ValidatePolicyContext(ctx agentcontrol.RequestContext) error {
	return a.policy.management.validateControlIdentity(ctx.TenantID, ctx.AgentID)
}

func (a *detectionPolicyApplication) BeginLocalPolicyMutation(ctx context.Context, mutation bool) (func(), error) {
	return a.policy.beginLocalPolicyMutation(ctx, mutation)
}

func (a *detectionPolicyApplication) ValidateDetection(ctx context.Context, document string) (applicationpolicy.DetectionCandidate, error) {
	return a.service.Validate(ctx, document)
}

func (a *detectionPolicyApplication) ActivateDetection(ctx context.Context, document string) (applicationpolicy.DetectionResult, error) {
	var result applicationpolicy.DetectionResult
	var activationErr error
	a.policy.withDetectionUpdateTransaction(func() {
		result, activationErr = a.service.Activate(ctx, document)
	})
	return result, activationErr
}

func (a *detectionPolicyApplication) PrepareDetection(_ context.Context, document string) (applicationpolicy.DetectionCandidate, error) {
	policy, err := parseDetectionPolicy(document)
	if err != nil {
		return nil, err
	}
	policy = policymodel.NormalizeDetectionPolicy(policy)
	engine, report := detectionadapter.NewWithRuntimeLimits(&policy, a.policy.currentCollectionIntent(), a.policy.detectionContentSnapshot(), a.policy.detectionLimits())
	active := policymodel.Normalize(a.policy.activePolicy())
	active.Detection = &policy
	endpoint := a.policy.currentEndpointPolicy()
	endpoint.Detection = policy
	endpoint.Version++
	return &detectionCandidate{detection: policy, endpoint: endpoint, policy: active, engine: engine, report: report}, nil
}

func parseDetectionPolicy(document string) (policymodel.DetectionPolicy, error) {
	return agentpolicy.DecodeDetectionDocument([]byte(document))
}

func (a *detectionPolicyApplication) PersistDetection(ctx context.Context, candidate applicationpolicy.DetectionCandidate) error {
	prepared, err := preparedDetection(candidate)
	if err != nil {
		return err
	}
	if a.policy.management.localStore == nil {
		return nil
	}
	return agentpolicy.SaveEffectiveEndpointPolicy(ctx, a.policy.management.localStore, prepared.endpoint)
}

func (a *detectionPolicyApplication) RecordRejectedDetection(candidate applicationpolicy.DetectionCandidate) {
	prepared, err := preparedDetection(candidate)
	if err != nil {
		return
	}
	a.policy.setDetectionStatus(prepared.policy, prepared.report, a.policy.contentStore().Snapshot())
}

func (a *detectionPolicyApplication) PublishDetection(candidate applicationpolicy.DetectionCandidate) {
	prepared, err := preparedDetection(candidate)
	if err != nil {
		return
	}
	a.policy.setEndpointPolicy(prepared.endpoint)
	a.policy.setPolicy(prepared.policy)
	a.policy.setDetection(prepared.engine)
	a.policy.setDetectionStatus(prepared.policy, prepared.report, a.policy.contentStore().Snapshot())
}

func preparedDetection(candidate applicationpolicy.DetectionCandidate) (*detectionCandidate, error) {
	prepared, ok := candidate.(*detectionCandidate)
	if !ok || prepared == nil {
		return nil, fmt.Errorf("unsupported detection policy candidate")
	}
	return prepared, nil
}
