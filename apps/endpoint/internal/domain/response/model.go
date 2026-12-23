package response

import (
	"fmt"
	"strings"
	"time"
)

type Mode string

const (
	ModeObserve Mode = "observe"
	ModeEnforce Mode = "enforce"
)

type Scope struct {
	Type     string
	Selector string
}

type Approval struct {
	Actor      string
	Role       string
	Approved   bool
	Reason     string
	ObservedAt time.Time
}

type Command struct {
	ID                string
	TenantID          string
	AgentID           string
	PolicyID          string
	PolicyVersion     uint64
	SignalID          string
	Labels            map[string]string
	Scope             Scope
	Action            string
	Mode              Mode
	Target            string
	Reason            string
	Capability        string
	Args              []byte
	Status            string
	Actor             string
	ApprovalRequired  bool
	ApprovalStatus    string
	ApprovalThreshold uint32
	ApprovalRoles     []string
	Approvals         []Approval
	ApprovedBy        string
	ApprovedAt        time.Time
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

type Policy struct {
	ID                string
	Version           uint64
	AllowedActions    []string
	AllowedModes      []Mode
	ApprovalRequired  bool
	ApprovalThreshold uint32
	ApprovalRoles     []string
	AllowDestructive  bool
}

type AuthorizationContext struct {
	TenantID     string
	AgentID      string
	RuntimeScope Scope
	ScopeKnown   bool
}

type Decision struct {
	Allowed bool
	Reason  string
}

type Ack struct {
	ResponseID  string
	TenantID    string
	AgentID     string
	Accepted    bool
	Unsupported bool
	ObserveOnly bool
	Executed    bool
	Message     string
	ObservedAt  time.Time
}

func Normalize(command Command) Command {
	command.Action = strings.TrimSpace(command.Action)
	if command.Action == "" {
		command.Action = "collect"
	}
	if command.Mode == "" {
		command.Mode = ModeObserve
	}
	return command
}

func Authorize(command Command, policy Policy, auth AuthorizationContext) Decision {
	command = Normalize(command)
	if decision := authorizeBinding(command, policy, auth); !decision.Allowed {
		return decision
	}
	if decision := authorizeModeAndAction(command, policy); !decision.Allowed {
		return decision
	}
	if decision := authorizeScope(command.Scope, auth.RuntimeScope, auth.ScopeKnown); !decision.Allowed {
		return decision
	}
	return authorizeApproval(command, policy)
}

func authorizeBinding(command Command, policy Policy, auth AuthorizationContext) Decision {
	if command.TenantID == "" || command.TenantID != auth.TenantID {
		return Decision{Reason: "response command tenant does not match agent identity"}
	}
	if command.AgentID == "" || command.AgentID != auth.AgentID {
		return Decision{Reason: "response command agent does not match agent identity"}
	}
	if command.PolicyID == "" || command.PolicyID != policy.ID {
		return Decision{Reason: "response command policy does not match active policy"}
	}
	if command.PolicyVersion == 0 || command.PolicyVersion != policy.Version {
		return Decision{Reason: "response command policy version does not match active policy"}
	}
	return Decision{Allowed: true}
}

func authorizeModeAndAction(command Command, policy Policy) Decision {
	modes := policy.AllowedModes
	if len(modes) == 0 {
		modes = []Mode{ModeObserve}
	}
	if !containsMode(modes, command.Mode) {
		return Decision{Reason: "response mode is not allowed by policy"}
	}
	if (destructive(command.Action) || destructiveCapability(command.Capability)) && !policy.AllowDestructive {
		return Decision{Reason: "destructive response action requires explicit policy approval"}
	}
	actions := policy.AllowedActions
	if len(actions) == 0 {
		actions = []string{"collect", "noop"}
	}
	if !contains(actions, command.Action) {
		return Decision{Reason: "response action is not allowed by policy"}
	}
	return Decision{Allowed: true}
}

func authorizeScope(command, runtime Scope, runtimeKnown bool) Decision {
	command.Type, command.Selector = strings.TrimSpace(command.Type), strings.TrimSpace(command.Selector)
	if command.Type == "" && command.Selector == "" {
		return Decision{Allowed: true}
	}
	if !runtimeKnown || strings.TrimSpace(runtime.Type) == "" {
		return Decision{Reason: "agent runtime scope is required for scoped response command"}
	}
	if command.Type != strings.TrimSpace(runtime.Type) || command.Selector != strings.TrimSpace(runtime.Selector) {
		return Decision{Reason: "response command scope does not match agent runtime scope"}
	}
	return Decision{Allowed: true}
}

func authorizeApproval(command Command, policy Policy) Decision {
	if !policy.ApprovalRequired && !command.ApprovalRequired && !requiresIrreversibleApproval(command) {
		return Decision{Allowed: true}
	}
	threshold := policy.ApprovalThreshold
	if threshold == 0 {
		threshold = command.ApprovalThreshold
	}
	if threshold == 0 {
		threshold = 1
	}
	roles := policy.ApprovalRoles
	if len(roles) == 0 {
		roles = command.ApprovalRoles
	}
	if approvalCount(command.Approvals, roles) < threshold {
		return Decision{Reason: fmt.Sprintf("response requires %d approved actor(s)", threshold)}
	}
	return Decision{Allowed: true}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == strings.TrimSpace(want) {
			return true
		}
	}
	return false
}

func containsMode(values []Mode, want Mode) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// readOnlyCapabilities never change host state. Capability, not the
// caller-supplied Action, decides what a command can do, so anything outside
// this list (including capabilities this build has never heard of) is treated
// as destructive.
var readOnlyCapabilities = map[string]bool{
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
}

// irreversibleCapabilities destroy data or secrets that the system cannot
// restore, so enforcing them always needs an explicit human approval.
var irreversibleCapabilities = map[string]bool{
	"delete_file":        true,
	"remove_persistence": true,
	"rotate_credentials": true,
}

func destructiveCapability(capability string) bool {
	capability = strings.TrimSpace(capability)
	return capability != "" && !readOnlyCapabilities[capability]
}

func requiresIrreversibleApproval(command Command) bool {
	return command.Mode == ModeEnforce && irreversibleCapabilities[strings.TrimSpace(command.Capability)]
}

func destructive(action string) bool {
	switch strings.TrimSpace(action) {
	case "kill", "block", "quarantine":
		return true
	default:
		return false
	}
}
