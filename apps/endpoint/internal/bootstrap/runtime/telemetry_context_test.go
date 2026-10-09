package runtime

import (
	"testing"

	"github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/config"
	policymodel "github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/domain/policy"
)

func TestRuntimeProjectsCurrentTelemetryContext(t *testing.T) {
	runner := &Coordinator{Config: config.Config{Agent: config.AgentConfig{
		ID: "device-a", HostID: "host-a", TenantID: "local", Labels: map[string]string{"site": "lab"},
	}}}
	runner.wireComponents()
	runner.managementState.setRuntimeIdentity(runtimeIdentity{AgentID: "agent-a", HostID: "host-a", TenantID: "tenant-a"})
	runner.policyState.setPolicy(policymodel.Policy{PolicyID: "managed-policy", Version: 7, Mode: "enforcing"})

	context := runner.telemetryState.TelemetryContext()

	if context.AgentID != "agent-a" || context.HostID != "host-a" || context.TenantID != "tenant-a" {
		t.Fatalf("identity context = %+v", context)
	}
	if context.PolicyID != "managed-policy" || context.PolicyVersion != 7 || context.PolicyMode != "enforcing" {
		t.Fatalf("policy context = %+v", context)
	}
	context.Labels["site"] = "changed"
	if runner.Config.Agent.Labels["site"] != "lab" {
		t.Fatalf("runtime labels were modified: %+v", runner.Config.Agent.Labels)
	}
}
