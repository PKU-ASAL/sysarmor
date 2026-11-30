package tetragon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

func TestBuildKillProcessPolicy(t *testing.T) {
	args, _ := json.Marshal(map[string]any{"process_names": []string{"/tmp/backupd", "/tmp/payload.sh"}})
	policy, err := buildEnforcementPolicy("kill_process", args, "test-cmd")
	if err != nil {
		t.Fatalf("buildEnforcementPolicy: %v", err)
	}
	s := string(policy)
	if !strings.Contains(s, "TracingPolicy") {
		t.Error("missing TracingPolicy kind")
	}
	if !strings.Contains(s, "Sigkill") {
		t.Error("missing Sigkill action")
	}
	if !strings.Contains(s, "/tmp/backupd") {
		t.Error("missing process name")
	}
	if !strings.Contains(s, `call: "sys_execve"`) {
		t.Error("missing sys_execve kprobe")
	}
}

func TestBuildNetworkBlockPolicy(t *testing.T) {
	args, _ := json.Marshal(map[string]any{"block_ips": []string{"10.0.0.5", "192.168.1.100"}})
	policy, err := buildEnforcementPolicy("isolate_host_network", args, "test-cmd")
	if err != nil {
		t.Fatalf("buildEnforcementPolicy: %v", err)
	}
	s := string(policy)
	if !strings.Contains(s, "Override") {
		t.Error("missing Override action")
	}
	if !strings.Contains(s, "10.0.0.5") {
		t.Error("missing block IP")
	}
	if !strings.Contains(s, `call: "security_socket_connect"`) {
		t.Error("missing security_socket_connect kprobe")
	}
}

func TestUnsupportedCapability(t *testing.T) {
	args, _ := json.Marshal(map[string]any{})
	_, err := buildEnforcementPolicy("delete_file", args, "test-cmd")
	if err == nil {
		t.Error("expected error for unsupported capability")
	}
}

func TestKillProcessMissingArgs(t *testing.T) {
	args, _ := json.Marshal(map[string]any{})
	_, err := buildEnforcementPolicy("kill_process", args, "test-cmd")
	if err == nil {
		t.Error("expected error for missing process_names")
	}
}

func TestEnforceUnsupportedReturnsUnsupportedAck(t *testing.T) {
	b := &Backend{PolicyPath: "/tmp/test"}
	cmd := contract.EnforcementCmd{
		ID: "resp-1", Action: "collect", Capability: "enumerate_host_profile",
		Args: json.RawMessage(`{}`),
	}
	ack, err := b.Enforce(nil, cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ack.Unsupported {
		t.Error("expected unsupported ack for non-enforcement capability")
	}
}

func TestEnforcePolicyName(t *testing.T) {
	name := enforcePolicyName("kill_process", "resp-abc123def456")
	if !strings.HasPrefix(name, "stair-enforce-kill_process-") {
		t.Errorf("unexpected policy name: %s", name)
	}
	if !strings.HasSuffix(name, ".yaml") {
		t.Errorf("expected .yaml suffix: %s", name)
	}
}
