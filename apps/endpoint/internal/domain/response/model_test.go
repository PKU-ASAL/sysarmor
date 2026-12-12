package response

import "testing"

func TestAuthorizeModeAndDestructiveAction(t *testing.T) {
	tests := []struct {
		name    string
		command Command
		policy  Policy
		allowed bool
		reason  string
	}{
		{name: "default observe collect", command: Command{Action: "collect"}, allowed: true},
		{name: "default rejects enforce", command: Command{Action: "noop", Mode: ModeEnforce}, reason: "response mode is not allowed by policy"},
		{name: "destructive requires opt in", command: Command{Action: "kill"}, reason: "destructive response action requires explicit policy approval"},
		{
			name: "explicit destructive enforce", command: Command{Action: "quarantine", Mode: ModeEnforce},
			policy: Policy{AllowedActions: []string{"quarantine"}, AllowedModes: []Mode{ModeEnforce}, AllowDestructive: true}, allowed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.command.TenantID, tt.command.AgentID = "tenant-a", "agent-a"
			tt.command.PolicyID, tt.command.PolicyVersion = "policy-a", 1
			tt.policy.ID, tt.policy.Version = "policy-a", 1
			decision := Authorize(tt.command, tt.policy, AuthorizationContext{TenantID: "tenant-a", AgentID: "agent-a"})
			if decision.Allowed != tt.allowed || decision.Reason != tt.reason {
				t.Fatalf("decision=%+v", decision)
			}
		})
	}
}

func TestAuthorizeRequiresDistinctAllowedApprovers(t *testing.T) {
	command := Command{
		Action: "collect",
		Approvals: []Approval{
			{Actor: "alice", Role: "responder", Approved: true},
			{Actor: "alice", Role: "responder", Approved: true},
			{Actor: "bob", Role: "viewer", Approved: true},
			{Actor: "carol", Role: "responder", Approved: true},
		},
	}
	policy := Policy{
		AllowedActions: []string{"collect"}, AllowedModes: []Mode{ModeObserve},
		ApprovalRequired: true, ApprovalThreshold: 2, ApprovalRoles: []string{"responder"},
	}
	command.TenantID, command.AgentID, command.PolicyID, command.PolicyVersion = "tenant-a", "agent-a", "policy-a", 1
	policy.ID, policy.Version = "policy-a", 1
	if decision := Authorize(command, policy, AuthorizationContext{TenantID: "tenant-a", AgentID: "agent-a"}); !decision.Allowed {
		t.Fatalf("decision=%+v", decision)
	}
}

func TestAuthorizeAndApprovalCountUseSameRoleNormalization(t *testing.T) {
	command := Command{
		TenantID: "tenant-a", AgentID: "agent-a", PolicyID: "policy-a", PolicyVersion: 1,
		Action: "collect", Approvals: []Approval{{Actor: "root", Role: " admin ", Approved: true}},
	}
	policy := Policy{
		ID: "policy-a", Version: 1, ApprovalRequired: true,
		AllowedActions: []string{"collect"}, AllowedModes: []Mode{ModeObserve}, ApprovalRoles: []string{"operator"},
	}
	if got := ApprovalCount(Command{ApprovalRoles: policy.ApprovalRoles, Approvals: command.Approvals}); got != 1 {
		t.Fatalf("approval count = %d", got)
	}
	if decision := Authorize(command, policy, AuthorizationContext{TenantID: "tenant-a", AgentID: "agent-a"}); !decision.Allowed {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestAuthorizeScope(t *testing.T) {
	tests := []struct {
		name         string
		command      Scope
		runtime      Scope
		runtimeKnown bool
		allowed      bool
	}{
		{name: "empty scope", allowed: true},
		{name: "matching scope", command: Scope{Type: "container", Selector: "abc"}, runtime: Scope{Type: "container", Selector: "abc"}, runtimeKnown: true, allowed: true},
		{name: "missing runtime scope", command: Scope{Type: "container", Selector: "abc"}},
		{name: "mismatched scope", command: Scope{Type: "container", Selector: "wrong"}, runtime: Scope{Type: "container", Selector: "abc"}, runtimeKnown: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := Authorize(Command{
				TenantID: "tenant-a", AgentID: "agent-a", PolicyID: "policy-a", PolicyVersion: 1,
				Action: "collect", Scope: tt.command,
			}, Policy{ID: "policy-a", Version: 1}, AuthorizationContext{
				TenantID: "tenant-a", AgentID: "agent-a", RuntimeScope: tt.runtime, ScopeKnown: tt.runtimeKnown,
			})
			if decision.Allowed != tt.allowed {
				t.Fatalf("decision=%+v", decision)
			}
		})
	}
}

func TestAuthorizeClassifiesByCapabilityNotCallerAction(t *testing.T) {
	enforceAll := Policy{
		AllowedActions: []string{"collect", "block", "quarantine"},
		AllowedModes:   []Mode{ModeObserve, ModeEnforce},
	}
	approved := []Approval{{Actor: "alice", Role: "responder", Approved: true}}
	tests := []struct {
		name    string
		command Command
		policy  Policy
		allowed bool
		reason  string
	}{
		{
			name:    "read-only capability stays allowed",
			command: Command{Action: "collect", Capability: "collect_and_search_logs", Mode: ModeEnforce},
			policy:  enforceAll, allowed: true,
		},
		{
			name:    "collect-labelled delete_file is still destructive",
			command: Command{Action: "collect", Capability: "delete_file", Mode: ModeEnforce},
			policy:  enforceAll, reason: "destructive response action requires explicit policy approval",
		},
		{
			name:    "unknown capability fails closed",
			command: Command{Action: "collect", Capability: "format_disk", Mode: ModeEnforce},
			policy:  enforceAll, reason: "destructive response action requires explicit policy approval",
		},
		{
			name:    "irreversible capability needs an approval even without policy approval",
			command: Command{Action: "quarantine", Capability: "delete_file", Mode: ModeEnforce},
			policy:  Policy{AllowedActions: enforceAll.AllowedActions, AllowedModes: enforceAll.AllowedModes, AllowDestructive: true},
			reason:  "response requires 1 approved actor(s)",
		},
		{
			name:    "irreversible capability runs once approved",
			command: Command{Action: "quarantine", Capability: "delete_file", Mode: ModeEnforce, Approvals: approved},
			policy:  Policy{AllowedActions: enforceAll.AllowedActions, AllowedModes: enforceAll.AllowedModes, AllowDestructive: true},
			allowed: true,
		},
		{
			name:    "reversible hardening needs no extra approval",
			command: Command{Action: "block", Capability: "deploy_rate_limiting", Mode: ModeEnforce},
			policy:  Policy{AllowedActions: enforceAll.AllowedActions, AllowedModes: enforceAll.AllowedModes, AllowDestructive: true},
			allowed: true,
		},
		{
			name:    "observe mode never needs the irreversible approval",
			command: Command{Action: "quarantine", Capability: "delete_file", Mode: ModeObserve},
			policy:  Policy{AllowedActions: enforceAll.AllowedActions, AllowedModes: enforceAll.AllowedModes, AllowDestructive: true},
			allowed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.command.TenantID, tt.command.AgentID = "tenant-a", "agent-a"
			tt.command.PolicyID, tt.command.PolicyVersion = "policy-a", 1
			tt.policy.ID, tt.policy.Version = "policy-a", 1
			decision := Authorize(tt.command, tt.policy, AuthorizationContext{TenantID: "tenant-a", AgentID: "agent-a"})
			if decision.Allowed != tt.allowed || decision.Reason != tt.reason {
				t.Fatalf("decision=%+v", decision)
			}
		})
	}
}
