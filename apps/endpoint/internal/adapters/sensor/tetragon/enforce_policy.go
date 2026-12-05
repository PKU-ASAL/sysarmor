package tetragon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

var supportedEnforceCapabilities = map[string]bool{
	"kill_process":               true,
	"terminate_user_sessions":    true,
	"isolate_host_network":       true,
	"deploy_host_firewall_policy": true,
}

type killProcessArgs struct {
	ProcessNames []string `json:"process_names"`
}

type isolateNetworkArgs struct {
	BlockIPs []string `json:"block_ips"`
}

func buildEnforcementPolicy(capability string, args json.RawMessage, commandID, target string) ([]byte, []contract.NamespaceSelector, error) {
	if !supportedEnforceCapabilities[capability] {
		return nil, nil, fmt.Errorf("unsupported enforcement capability: %s", capability)
	}
	scopes := resolveEnforcementScope(target)
	if len(scopes) == 0 {
		return nil, nil, fmt.Errorf("cannot resolve enforcement scope: target %q does not identify a live container; refusing host-wide policy", target)
	}
	switch capability {
	case "kill_process", "terminate_user_sessions":
		policy, err := buildKillProcessPolicy(args, commandID, scopes)
		return policy, scopes, err
	case "isolate_host_network", "deploy_host_firewall_policy":
		policy, err := buildNetworkBlockPolicy(args, commandID, scopes)
		return policy, scopes, err
	default:
		return nil, nil, fmt.Errorf("unsupported enforcement capability: %s", capability)
	}
}

// uniqueEnforceName makes the in-Tetragon policy name unique per response
// command so repeated enforcement for the same capability with different
// arguments can coexist instead of colliding on a fixed name.
func uniqueEnforceName(prefix, commandID string) string {
	short := commandID
	if len(short) > 8 {
		short = short[:8]
	}
	if short == "" {
		short = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return "stair-enforce-" + prefix + "-" + short
}

func buildKillProcessPolicy(args json.RawMessage, commandID string, scopes []contract.NamespaceSelector) ([]byte, error) {
	var parsed killProcessArgs
	if err := json.Unmarshal(args, &parsed); err != nil {
		return nil, fmt.Errorf("parse kill_process args: %w", err)
	}
	names := cleanStrings(parsed.ProcessNames)
	if len(names) == 0 {
		return nil, fmt.Errorf("kill_process requires process_names")
	}
	var out bytes.Buffer
	out.WriteString("apiVersion: cilium.io/v1alpha1\n")
	out.WriteString("kind: TracingPolicy\n")
	out.WriteString("metadata:\n")
	out.WriteString("  name: " + strconv.Quote(uniqueEnforceName("kill-process", commandID)) + "\n")
	out.WriteString("spec:\n")
	out.WriteString("  kprobes:\n")
	out.WriteString(`  - call: "sys_execve"
    syscall: true
    args:
    - index: 0
      type: "string"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
`)
	for _, name := range names {
		fmt.Fprintf(&out, "        - %q\n", name)
	}
	writeNamespaceSelectors(&out, scopes, "      ")
	out.WriteString("      matchActions:\n")
	out.WriteString("      - action: Sigkill\n")
	return out.Bytes(), nil
}

func buildNetworkBlockPolicy(args json.RawMessage, commandID string, scopes []contract.NamespaceSelector) ([]byte, error) {
	var parsed isolateNetworkArgs
	if err := json.Unmarshal(args, &parsed); err != nil {
		return nil, fmt.Errorf("parse isolate_host_network args: %w", err)
	}
	ips := cleanStrings(parsed.BlockIPs)
	if len(ips) == 0 {
		return nil, fmt.Errorf("isolate_host_network requires block_ips")
	}
	var out bytes.Buffer
	out.WriteString("apiVersion: cilium.io/v1alpha1\n")
	out.WriteString("kind: TracingPolicy\n")
	out.WriteString("metadata:\n")
	out.WriteString("  name: " + strconv.Quote(uniqueEnforceName("network-block", commandID)) + "\n")
	out.WriteString("spec:\n")
	out.WriteString("  kprobes:\n")
	out.WriteString(`  - call: "security_socket_connect"
    syscall: false
    args:
    - index: 1
      type: "sockaddr"
    selectors:
    - matchArgs:
      - index: 1
        operator: "SAddr"
        values:
`)
	for _, ip := range ips {
		fmt.Fprintf(&out, "        - %q\n", ip)
	}
	writeNamespaceSelectors(&out, scopes, "      ")
	out.WriteString("      matchActions:\n")
	out.WriteString("      - action: Sigkill\n")
	return out.Bytes(), nil
}

func cleanStrings(values []string) []string {
	var result []string
	for _, v := range values {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
