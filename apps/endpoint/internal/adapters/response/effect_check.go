package response

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

const (
	EffectEffective   = "effective"
	EffectIneffective = "ineffective"
	EffectHighRisk    = "high_risk"
)

func runEffectCheck(ctx context.Context, executor *ScriptExecutor, cmd contract.EnforcementCmd, execOutput string) string {
	if cmd.Capability == "validate_clean_state" {
		return classifyValidateOutput(execOutput)
	}
	validateArgs, err := buildValidateArgs(cmd)
	if err != nil {
		return EffectIneffective
	}
	validateCmd := contract.EnforcementCmd{
		ID:         cmd.ID + "-effect",
		Capability: "validate_clean_state",
		Args:       validateArgs,
		Target:     cmd.Target,
	}
	ack, err := executor.Enforce(ctx, validateCmd)
	if err != nil || !ack.Accepted {
		return classifyValidateOutput(ack.Message)
	}
	return classifyValidateOutput(ack.Message)
}

func classifyValidateOutput(output string) string {
	lowered := strings.ToLower(output)
	if strings.Contains(lowered, "validation checks passed") || strings.Contains(lowered, "status=success") {
		return EffectEffective
	}
	if strings.Contains(lowered, "missing") || strings.Contains(lowered, "present") || strings.Contains(lowered, "not_running") {
		return EffectIneffective
	}
	if strings.Contains(lowered, "high_risk") || strings.Contains(lowered, "service") && strings.Contains(lowered, "broken") {
		return EffectHighRisk
	}
	return EffectIneffective
}

func buildValidateArgs(cmd contract.EnforcementCmd) (json.RawMessage, error) {
	var args map[string]any
	if err := json.Unmarshal(cmd.Args, &args); err != nil {
		return nil, fmt.Errorf("parse args: %w", err)
	}
	validate := map[string]any{}
	if paths, ok := args["target_paths"]; ok {
		validate["must_absent_paths"] = paths
	}
	if procs, ok := args["process_names"]; ok {
		validate["must_absent_processes"] = procs
	}
	if users, ok := args["target_users"]; ok {
		validate["must_present_users"] = users
	}
	result, err := json.Marshal(validate)
	if err != nil {
		return nil, err
	}
	return result, nil
}
