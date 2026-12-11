package response

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"

	"github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/adapters/sensor/tetragon"
)

// ScriptExecutorEnforcer lets the executor clear Tetragon enforcement
// policies that would kill its own in-container script processes. The
// tetragon backend implements this; a nil value skips the cleanup.
type ScriptExecutorEnforcer interface {
	ClearPoliciesForContainer(containerID string)
	ClearFilePoliciesForContainer(containerID string)
}

// fileTouchingScripts read, write, or delete files inside the target
// container and can therefore trip artifact-tripwire kill policies;
// all other scripts only spawn /bin/sh, which only prefix policies match.
var fileTouchingScripts = map[string]bool{
	"delete_file":         true,
	"remove_persistence":  true,
	"tighten_file_permissions": true,
	"preserve_artifact_copy":   true,
	"hash_preserved_artifact":  true,
	"scan_web_root_iocs":  true,
	"hunt_persistence_locations": true,
	"validate_clean_state": true,
}

var scriptSupportedCapabilities = map[string]bool{
	"enumerate_host_profile":              true,
	"collect_and_search_logs":             true,
	"enumerate_process_and_file_activity": true,
	"collect_network_connections":         true,
	"detect_service_bindings":             true,
	"scan_web_root_iocs":                  true,
	"hunt_persistence_locations":          true,
	"preserve_artifact_copy":              true,
	"hash_preserved_artifact":             true,
	"validate_clean_state":                true,
	"delete_file":                         true,
	"remove_persistence":                  true,
	"tighten_file_permissions":            true,
	"rotate_credentials":                  true,
	"configure_sshd":                      true,
	"restart_service":                     true,
	"deploy_web_access_control":           true,
	"deploy_ftp_access_control":           true,
	"deploy_account_lockout_policy":       true,
	"deploy_rate_limiting":                true,
	"deploy_connection_limit":             true,
	// Network-block capabilities execute host-side iptables scripts: victim
	// images carry no iptables and in-container rules are attacker-removable,
	// so DOCKER-USER beats the kill-on-connect Tetragon policy here.
	"isolate_host_network":                true,
	"deploy_host_firewall_policy":         true,
	"disable_insecure_service":            true,
	"disable_or_patch_vulnerable_service": true,
	"patch_shellshock":                    true,
	"harden_smb_service":                  true,
	"harden_elasticsearch":                true,
	"audit_sudoers":                       true,
	"harden_kernel_network":               true,
	"reconcile_http_listener":             true,
}

type scriptResult struct {
	ScriptID      string `json:"script_id"`
	ContainerName string `json:"container_name"`
	Status        string `json:"status"`
	Details       any    `json:"details"`
}

type ScriptExecutor struct {
	scriptDir string
	pythonBin string
	timeout   time.Duration
	enforcer  ScriptExecutorEnforcer
}

func NewScriptExecutor(scriptDir, pythonBin string) *ScriptExecutor {
	if pythonBin == "" {
		pythonBin = "python3"
	}
	return &ScriptExecutor{scriptDir: scriptDir, pythonBin: pythonBin, timeout: 120 * time.Second}
}

func (s *ScriptExecutor) SetEnforcer(enforcer ScriptExecutorEnforcer) {
	s.enforcer = enforcer
}

func (s *ScriptExecutor) Enforce(ctx context.Context, cmd contract.EnforcementCmd) (contract.EnforcementAck, error) {
	if !scriptSupportedCapabilities[cmd.Capability] {
		return contract.UnsupportedAck(cmd, fmt.Sprintf("script executor does not support capability: %s", cmd.Capability)), nil
	}
	scriptPath := filepath.Join(s.scriptDir, cmd.Capability+".py")
	container := resolveContainer(cmd)
	if container == "" {
		return contract.UnsupportedAck(cmd, "cannot resolve container from command"), nil
	}
	// A prefix kill policy scoped to the target container would SIGKILL
	// the very /bin/sh process this script needs (docker_exec uses sh
	// -lc); artifact tripwires additionally fire on scripts that touch
	// the attack files. Clear only what this script can actually trip
	// (R10: the old blanket clear silently disarmed containment).
	if s.enforcer != nil {
		if fileTouchingScripts[cmd.Capability] {
			s.enforcer.ClearFilePoliciesForContainer(container)
		} else {
			s.enforcer.ClearPoliciesForContainer(container)
		}
	}
	argsJSON := string(cmd.Args)
	if argsJSON == "" {
		argsJSON = "{}"
	}
	execCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	command := exec.CommandContext(execCtx, s.pythonBin, scriptPath, "--container", container, "--args-json", argsJSON)
	output, err := command.CombinedOutput()
	if err != nil {
		return contract.EnforcementAck{
			ID: cmd.ID, Accepted: false,
			Message: fmt.Sprintf("script %s failed: %v: %s", cmd.Capability, err, truncateOutput(output)),
		}, nil
	}
	result, parseErr := parseScriptResult(output)
	if parseErr != nil {
		return contract.EnforcementAck{
			ID: cmd.ID, Accepted: false,
			Message: fmt.Sprintf("parse script output: %v: %s", parseErr, truncateOutput(output)),
		}, nil
	}
	if result.Status == "success" {
		return contract.EnforcementAck{
			ID: cmd.ID, Accepted: true,
			Message: fmt.Sprintf("script %s succeeded: %s", cmd.Capability, result.Status),
		}, nil
	}
	return contract.EnforcementAck{
		ID: cmd.ID, Accepted: false,
		Message: fmt.Sprintf("script %s status=%s", cmd.Capability, result.Status),
	}, nil
}

func resolveContainer(cmd contract.EnforcementCmd) string {
	// STAIR targets are JSON arrays of entity strings (node names, container
	// ids, process/file entities); the shared resolver knows how to map them
	// to a live container id.
	if containerID, ok := tetragon.ResolveTargetContainer(cmd.Target); ok {
		return containerID
	}
	if cmd.Target != "" {
		var entities []map[string]any
		if err := json.Unmarshal([]byte(cmd.Target), &entities); err == nil {
			for _, ent := range entities {
				for _, key := range []string{"container", "container_name", "hostname", "host", "value"} {
					if val, ok := ent[key]; ok {
						if str, ok := val.(string); ok && str != "" {
							return str
						}
					}
				}
			}
		}
	}
	if len(cmd.Args) > 0 {
		var args map[string]any
		if err := json.Unmarshal(cmd.Args, &args); err == nil {
			if container, ok := args["container_name"]; ok {
				if str, ok := container.(string); ok && str != "" {
					return str
				}
			}
		}
	}
	return ""
}

func parseScriptResult(output []byte) (scriptResult, error) {
	var result scriptResult
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "{") {
			if err := json.Unmarshal([]byte(line), &result); err == nil {
				return result, nil
			}
		}
	}
	return result, fmt.Errorf("no JSON line in output")
}

func truncateOutput(output []byte) string {
	s := strings.TrimSpace(string(output))
	if len(s) > 500 {
		return s[:500] + "..."
	}
	return s
}
