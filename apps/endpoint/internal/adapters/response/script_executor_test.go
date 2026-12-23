package response

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/ports"
	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

func TestScriptExecutorUnsupportedCapability(t *testing.T) {
	executor := NewScriptExecutor("/tmp/scripts", "python3")
	cmd := contract.EnforcementCmd{ID: "r1", Capability: "kill_process", Args: json.RawMessage(`{}`)}
	ack, err := executor.Enforce(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ack.Unsupported {
		t.Error("expected unsupported for kill_process on script executor")
	}
}

func TestResolveContainerFromTarget(t *testing.T) {
	cmd := contract.EnforcementCmd{
		Target: `[{"type":"hostname","value":"web-server-01"}]`,
		Args:   json.RawMessage(`{}`),
	}
	container := resolveContainer(cmd)
	if container != "web-server-01" {
		t.Errorf("expected web-server-01, got %s", container)
	}
}

func TestResolveContainerFromArgs(t *testing.T) {
	cmd := contract.EnforcementCmd{
		Target: "",
		Args:   json.RawMessage(`{"container_name":"victim-endpoint"}`),
	}
	container := resolveContainer(cmd)
	if container != "victim-endpoint" {
		t.Errorf("expected victim-endpoint, got %s", container)
	}
}

func TestResolveContainerEmpty(t *testing.T) {
	cmd := contract.EnforcementCmd{Args: json.RawMessage(`{}`)}
	if resolveContainer(cmd) != "" {
		t.Error("expected empty container")
	}
}

func TestParseScriptResult(t *testing.T) {
	output := []byte("some log line\n{\"script_id\":\"delete_file\",\"status\":\"success\",\"details\":{}}")
	result, err := parseScriptResult(output)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if result.Status != "success" {
		t.Errorf("expected success, got %s", result.Status)
	}
}

func TestParseScriptResultNoJSON(t *testing.T) {
	_, err := parseScriptResult([]byte("no json here"))
	if err == nil {
		t.Error("expected error for no JSON")
	}
}

func TestEnforcerRoutesKillToTetragon(t *testing.T) {
	tetragon := &recordingBackend{}
	script := &recordingBackend{}
	enforcer := NewMultiEnforcer(tetragon, script)
	_, _ = enforcer.Enforce(context.Background(), portsResponseExecution("kill_process"))
	if tetragon.command.Capability != "kill_process" {
		t.Error("kill_process should route to tetragon backend")
	}
	if script.command.Capability != "" {
		t.Error("kill_process should not route to script backend")
	}
}

func TestEnforcerRoutesDeleteFileToScript(t *testing.T) {
	tetragon := &recordingBackend{}
	script := &recordingBackend{}
	enforcer := NewMultiEnforcer(tetragon, script)
	_, _ = enforcer.Enforce(context.Background(), portsResponseExecution("delete_file"))
	if script.command.Capability != "delete_file" {
		t.Error("delete_file should route to script backend")
	}
	if tetragon.command.Capability != "" {
		t.Error("delete_file should not route to tetragon")
	}
}

func TestEnforcerNoBackendReturnsUnsupported(t *testing.T) {
	enforcer := &Enforcer{}
	ack, err := enforcer.Enforce(context.Background(), portsResponseExecution("unknown_cap"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ack.Unsupported {
		t.Error("expected unsupported when no backend matches")
	}
}

func TestClassifyValidateOutputEffective(t *testing.T) {
	result := classifyValidateOutput("Validation checks passed.")
	if result != EffectEffective {
		t.Errorf("expected effective, got %s", result)
	}
}

func TestClassifyValidateOutputIneffective(t *testing.T) {
	result := classifyValidateOutput("PRESENT /tmp/backupd")
	if result != EffectIneffective {
		t.Errorf("expected ineffective, got %s", result)
	}
}

func portsResponseExecution(capability string) ports.ResponseExecution {
	return ports.ResponseExecution{ID: "r1", Action: "kill", Capability: capability, Args: json.RawMessage(`{}`)}
}

func TestScriptExecutorIntegrationWithMockScript(t *testing.T) {
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "validate_clean_state.py")
	scriptContent := `#!/usr/bin/env python3
import json, sys
print(json.dumps({"script_id":"validate_clean_state","container_name":"test","status":"success","details":{}}))
sys.exit(0)
`
	if err := writeFile(scriptPath, scriptContent); err != nil {
		t.Fatalf("write script: %v", err)
	}
	executor := NewScriptExecutor(dir, "python3")
	cmd := contract.EnforcementCmd{
		ID: "r1", Capability: "validate_clean_state",
		Target: `[{"type":"hostname","value":"test-host"}]`,
		Args:   json.RawMessage(`{}`),
	}
	ack, err := executor.Enforce(context.Background(), cmd)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !ack.Accepted {
		t.Errorf("expected accepted, got message: %s", ack.Message)
	}
}

func writeFile(path, content string) error {
	return exec.Command("sh", "-c", "cat > "+filepath.ToSlash(path)+" <<'EOF'\n"+content+"\nEOF").Run()
}
