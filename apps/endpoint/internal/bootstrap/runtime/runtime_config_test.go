package runtime

import (
	"strings"
	"testing"

	agentcontent "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/content"
	detectionruntime "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/detection/runtime"
	policymodel "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/policy"
)

func TestRuntimeRejectsStartupDetectionWithoutRuleSet(t *testing.T) {
	runner := &Coordinator{policyState: policyRuntime{content: agentcontent.NewStore()}}
	err := runner.policyState.applyStartupDetection(policymodel.DefaultPolicy("default"))
	if err == nil || !strings.Contains(err.Error(), "explicit ruleset") {
		t.Fatalf("applyStartupDetection() error = %v, want explicit ruleset error", err)
	}
}

func TestDetectionStatusIncludesDefaultManifestVersion(t *testing.T) {
	runner := &Coordinator{}
	policy := policymodel.DefaultPolicy("default")
	policy.Detection = &policymodel.DetectionPolicy{PolicyID: "detection-test"}
	runner.policyState.setDetectionStatus(policy, detectionruntime.ApplyReport{Status: "applied"}, agentcontent.Snapshot{DefaultManifestVersion: "release-v1"})
	if got := runner.healthRuntime().detectionHealth().DefaultManifestVersion; got != "release-v1" {
		t.Fatalf("detection manifest version = %q, want release-v1", got)
	}
}
