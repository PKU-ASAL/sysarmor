package runtime

import (
	"testing"

	agentpolicy "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/policy"
	agentcontrol "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/application/control"
)

func TestDetectionProductionPathPersistsUnifiedEndpointBeforePublish(t *testing.T) {
	store := openEndpointPolicyStore(t)
	t.Cleanup(func() { _ = store.Close() })
	endpoint := parseEndpointPolicy(t, standaloneEndpointPolicyJSON)
	if err := agentpolicy.SaveEffectiveEndpointPolicy(t.Context(), store, endpoint); err != nil {
		t.Fatal(err)
	}
	runner := newEndpointPolicyRunner(t, store, &healthOnlySensor{})
	runner.policyState.setEndpointPolicy(endpoint)
	result := newApplicationPolicyController(runner, nil, nil).ApplyPolicy(t.Context(), agentcontrol.PolicyCommand{
		PolicyType: "detection", Source: agentcontrol.PolicySourceStandalone,
		Document: `{"policy_id":"detection-a","version":2,"rulesets":[{"ref":"ruleset:cep-endpoint"}]}`,
	})
	if result.Status == "rejected" {
		t.Fatalf("result=%+v", result)
	}
	record, ok, err := store.Policy(t.Context(), "endpoint")
	if err != nil || !ok {
		t.Fatalf("stored endpoint ok=%t err=%v", ok, err)
	}
	persisted, err := agentpolicy.ParseEndpointPolicy(record.Document)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.Version != 2 || persisted.Detection.PolicyID != "detection-a" || runner.policyState.currentEndpointPolicy().Detection.PolicyID != "detection-a" {
		t.Fatalf("persisted=%+v runtime=%+v", persisted, runner.policyState.currentEndpointPolicy())
	}
}

func TestDetectionRejectedBuildKeepsCurrentRuntime(t *testing.T) {
	runner := newEndpointPolicyRunner(t, nil, &healthOnlySensor{})
	endpoint := parseEndpointPolicy(t, standaloneEndpointPolicyJSON)
	runner.policyState.setEndpointPolicy(endpoint)
	before := runner.policyState.currentDetection()
	result := newApplicationPolicyController(runner, nil, nil).ApplyPolicy(t.Context(), agentcontrol.PolicyCommand{
		PolicyType: "detection", Source: agentcontrol.PolicySourceStandalone,
		Document: `{"policy_id":"bad","version":2,"rulesets":[{"ref":"ruleset:missing"}]}`,
	})
	if result.Status != "rejected" || runner.policyState.currentEndpointPolicy().PolicyID != "standalone" || runner.policyState.currentDetection() != before {
		t.Fatalf("result=%+v endpoint=%+v", result, runner.policyState.currentEndpointPolicy())
	}
}
