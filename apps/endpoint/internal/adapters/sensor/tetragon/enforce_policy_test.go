package tetragon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

func TestBuildKillProcessPolicy(t *testing.T) {
	args, _ := json.Marshal(map[string]any{"process_names": []string{"/tmp/backupd", "/tmp/payload.sh"}})
	policy, err := buildKillProcessPolicy(args, "test-cmd", []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026535088"}}}, "abcdef1234567890")
	if err != nil {
		t.Fatalf("buildKillProcessPolicy: %v", err)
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
	if !strings.Contains(s, "matchNamespaces") || !strings.Contains(s, `"4026535088"`) {
		t.Error("missing container scope selector")
	}
}

func TestBuildKillProcessPolicyWithArtifactPaths(t *testing.T) {
	args, _ := json.Marshal(map[string]any{
		"process_names":  []string{"/bin/sh", "/usr/local/bin/php"},
		"artifact_paths": []string{"/tmp/smoke-d1.php"},
	})
	policy, err := buildKillProcessPolicy(args, "test-cmd", []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026535148"}}}, "abcdef1234567890")
	if err != nil {
		t.Fatalf("buildKillProcessPolicy: %v", err)
	}
	s := string(policy)
	if !strings.Contains(s, `call: "security_file_permission"`) {
		t.Error("artifact tripwire must hook security_file_permission")
	}
	if !strings.Contains(s, `type: "file"`) {
		t.Error("file_permission hook must extract the file arg")
	}
	if !strings.Contains(s, "/tmp/smoke-d1.php") {
		t.Error("missing artifact path values")
	}
	if strings.Count(s, "/tmp/smoke-d1.php") < 2 {
		t.Error("artifact paths must be wired into both the exec and file hooks")
	}
	if strings.Contains(s, "/bin/sh") {
		t.Error("artifact mode must not emit the broad binary-name match (cron FP source)")
	}
}

func TestBuildKillProcessPolicyArtifactOnlyWithoutNames(t *testing.T) {
	args, _ := json.Marshal(map[string]any{"artifact_paths": []string{"/dev/shm/payload.sh"}})
	_, err := buildKillProcessPolicy(args, "test-cmd", []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026535148"}}}, "abcdef1234567890")
	if err != nil {
		t.Errorf("artifact_paths alone must be accepted: %v", err)
	}
}

func TestBuildNetworkBlockPolicy(t *testing.T) {
	args, _ := json.Marshal(map[string]any{"block_ips": []string{"10.0.0.5", "192.168.1.100"}})
	policy, err := buildNetworkBlockPolicy(args, "test-cmd", []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026534598"}}})
	if err != nil {
		t.Fatalf("buildNetworkBlockPolicy: %v", err)
	}
	s := string(policy)
	if !strings.Contains(s, "Sigkill") {
		t.Error("missing Sigkill action")
	}
	if !strings.Contains(s, `operator: "SAddr"`) {
		t.Error("network block must use the SAddr sockaddr operator")
	}
	if !strings.Contains(s, "10.0.0.5") {
		t.Error("missing block IP")
	}
	if !strings.Contains(s, `call: "security_socket_connect"`) {
		t.Error("missing security_socket_connect kprobe")
	}
	if !strings.Contains(s, "matchNamespaces") || !strings.Contains(s, `"4026534598"`) {
		t.Error("missing container scope selector")
	}
	if strings.Contains(s, "retvalError") || strings.Contains(s, "retval:") {
		t.Error("policy must not emit Override retval fields (rejected by Tetragon v1.7)")
	}
	if strings.Contains(s, "DAddr") {
		t.Error("DAddr operator is rejected by this Tetragon build")
	}
}

func TestUnsupportedCapability(t *testing.T) {
	args, _ := json.Marshal(map[string]any{})
	_, _, err := buildEnforcementPolicy("delete_file", args, "test-cmd", `["sysbox-lab-l3-ecommerce-node-web"]`)
	if err == nil {
		t.Error("expected error for unsupported capability")
	}
}

func TestEnforcementRejectsUnscopedTarget(t *testing.T) {
	args, _ := json.Marshal(map[string]any{"process_names": []string{"/bin/sh"}})
	_, _, err := buildEnforcementPolicy("kill_process", args, "test-cmd", `["process:/bin/sh", "5cb7d3421a3eda7bdfe002ee"]`)
	if err == nil {
		t.Fatal("expected fail-closed error for target without live container")
	}
	if !strings.Contains(err.Error(), "refusing host-wide policy") {
		t.Errorf("error should explain the fail-closed refusal, got: %v", err)
	}
}

func TestKillProcessMissingArgs(t *testing.T) {
	args, _ := json.Marshal(map[string]any{})
	_, _, err := buildEnforcementPolicy("kill_process", args, "test-cmd", `["sysbox-lab-l3-ecommerce-node-web"]`)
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

func TestSemanticFingerprintEquivalence(t *testing.T) {
	scope := []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026535088"}}}
	first, _ := json.Marshal(map[string]any{"process_names": []string{"/bin/sh", "/usr/local/bin/php"}})
	reordered, _ := json.Marshal(map[string]any{"process_names": []string{"/usr/local/bin/php", "/bin/sh"}})
	if semanticFingerprint("kill_process", first, scope) != semanticFingerprint("kill_process", reordered, scope) {
		t.Error("argument list order must not change the fingerprint")
	}
	other, _ := json.Marshal(map[string]any{"process_names": []string{"/usr/local/bin/php"}})
	if semanticFingerprint("kill_process", first, scope) == semanticFingerprint("kill_process", other, scope) {
		t.Error("different process_names must produce different fingerprints")
	}
	otherScope := []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026534598"}}}
	if semanticFingerprint("kill_process", first, scope) == semanticFingerprint("kill_process", first, otherScope) {
		t.Error("different scope must produce different fingerprints")
	}
	scopeReordered := []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026535088", "4026534598"}}}
	scopeSorted := []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026534598", "4026535088"}}}
	if semanticFingerprint("kill_process", first, scopeReordered) != semanticFingerprint("kill_process", first, scopeSorted) {
		t.Error("scope value order must not change the fingerprint")
	}
}

func TestKillPolicyNameEncodesModeAndContainer(t *testing.T) {
	artifact := killPolicyName("artifact", "ee8850084e5b9f2b", "resp-abc123")
	prefix := killPolicyName("prefix", "ee8850084e5b9f2b", "resp-abc123")
	if !strings.HasPrefix(artifact, "stair-enforce-kill-artifact-ee885008-") {
		t.Errorf("artifact policy name must encode mode+container: %s", artifact)
	}
	if !strings.HasPrefix(prefix, "stair-enforce-kill-prefix-ee885008-") {
		t.Errorf("prefix policy name must encode mode+container: %s", prefix)
	}
}

func TestBuildKillProcessPolicyNamesByMode(t *testing.T) {
	artifactArgs, _ := json.Marshal(map[string]any{"artifact_paths": []string{"/tmp/x.php"}})
	prefixArgs, _ := json.Marshal(map[string]any{"process_names": []string{"/bin/sh"}})
	scope := []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026535148"}}}
	artifactPolicy, err := buildKillProcessPolicy(artifactArgs, "test-cmd", scope, "ee8850084e5b9f2b")
	if err != nil {
		t.Fatalf("artifact build: %v", err)
	}
	if !strings.Contains(string(artifactPolicy), "stair-enforce-kill-artifact-ee885008-") {
		t.Errorf("artifact-mode policy must carry the artifact name: %s", artifactPolicy)
	}
	prefixPolicy, err := buildKillProcessPolicy(prefixArgs, "test-cmd", scope, "ee8850084e5b9f2b")
	if err != nil {
		t.Fatalf("prefix build: %v", err)
	}
	if !strings.Contains(string(prefixPolicy), "stair-enforce-kill-prefix-ee885008-") {
		t.Errorf("prefix-mode policy must carry the prefix name: %s", prefixPolicy)
	}
}

func TestKillProcessRejectsProtectedOrRelativeMatchers(t *testing.T) {
	scopes := []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026535148"}}}
	for _, value := range []string{"/", "/bin", "/usr/bin", "/proc", "sh", "./sh"} {
		args, _ := json.Marshal(map[string]any{"process_names": []string{value}})
		if _, err := buildKillProcessPolicy(args, "test-cmd", scopes, "abcdef1234567890"); err == nil {
			t.Errorf("process_names %q must be rejected", value)
		}
	}
}

func TestNetworkBlockRejectsUnboundedOrLocalAddresses(t *testing.T) {
	scopes := []contract.NamespaceSelector{{Namespace: "Pid", Values: []string{"4026534598"}}}
	for _, value := range []string{"0.0.0.0/0", "::/0", "127.0.0.1", "::1", "not-an-ip"} {
		args, _ := json.Marshal(map[string]any{"block_ips": []string{value}})
		if _, err := buildNetworkBlockPolicy(args, "test-cmd", scopes); err == nil {
			t.Errorf("block_ips %q must be rejected", value)
		}
	}
	args, _ := json.Marshal(map[string]any{"block_ips": []string{"10.0.0.5", "198.51.100.0/24"}})
	if _, err := buildNetworkBlockPolicy(args, "test-cmd", scopes); err != nil {
		t.Fatalf("valid block_ips rejected: %v", err)
	}
}
