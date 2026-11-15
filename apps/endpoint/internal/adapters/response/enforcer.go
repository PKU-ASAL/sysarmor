package response

import (
	"context"

	"github.com/sysarmor/sysarmor-next-project/apps/endpoint/internal/ports"
	"github.com/sysarmor/sysarmor-next-project/packages/sensor-sdk/contract"
)

type Backend interface {
	Enforce(context.Context, contract.EnforcementCmd) (contract.EnforcementAck, error)
}

type Enforcer struct {
	tetragonBackend Backend
	scriptBackend   Backend
}

func NewEnforcer(backend Backend) *Enforcer {
	return &Enforcer{tetragonBackend: backend}
}

func NewMultiEnforcer(tetragonBackend, scriptBackend Backend) *Enforcer {
	return &Enforcer{tetragonBackend: tetragonBackend, scriptBackend: scriptBackend}
}

func (e *Enforcer) Enforce(ctx context.Context, command ports.ResponseExecution) (ports.ResponseExecutionAck, error) {
	backend := e.selectBackend(command.Capability)
	if backend == nil {
		return ports.ResponseExecutionAck{
			ID: command.ID, Unsupported: true,
			Message: "no backend supports capability: " + command.Capability,
		}, nil
	}
	ack, err := backend.Enforce(ctx, contract.EnforcementCmd{
		ID: command.ID, Action: command.Action, Target: command.Target, Reason: command.Reason,
		Capability: command.Capability, Args: command.Args,
	})
	return ports.ResponseExecutionAck{
		ID: ack.ID, Accepted: ack.Accepted, Unsupported: ack.Unsupported,
		ObserveOnly: ack.ObserveOnly, Message: ack.Message,
	}, err
}

func (e *Enforcer) selectBackend(capability string) Backend {
	if capability == "" {
		return e.tetragonBackend
	}
	if scriptSupportedCapabilities[capability] && e.scriptBackend != nil {
		return e.scriptBackend
	}
	if e.tetragonBackend != nil {
		return e.tetragonBackend
	}
	return nil
}
