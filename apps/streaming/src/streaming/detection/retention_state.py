"""Bounded fact retention and record identities shared by detection state."""

from dataclasses import dataclass
from packages.contracts.proto.streaming.v1 import streaming_pb2

DEFAULT_STATE_RETENTION_NS = 300_000_000_000
MAX_SCOPE_RECORDS = 100_000


@dataclass(frozen=True)
class _Eviction:
    changed: bool = False
    event_refs: tuple[str, ...] = ()
    signal_refs: tuple[str, ...] = ()


def evict(scope, max_scope_records) -> _Eviction:
    before_count = len(scope.events) + len(scope.signals)
    if (
        before_count <= max_scope_records
        and len(scope.emitted) <= max_scope_records
        and (scope.next_expiry_ns == 0 or scope.next_expiry_ns > scope.latest_ns)
    ):
        return _Eviction()
    before_events = {_record_id(record): record.event.id for _, record in scope.events}
    before_signals = {_record_id(record): record.signal.id for _, record in scope.signals}
    scope.events = [
        item for item in scope.events
        if scope.expiries.get(_record_id(item[1]), DEFAULT_STATE_RETENTION_NS + item[0]) > scope.latest_ns
    ]
    scope.signals = [
        item for item in scope.signals
        if scope.expiries.get(_record_id(item[1]), DEFAULT_STATE_RETENTION_NS + item[0]) > scope.latest_ns
    ]
    retained = sorted([*scope.events, *scope.signals], key=_record_order)[
        -max_scope_records :
    ]
    scope.events = [item for item in retained if item[1].WhichOneof("payload") == "event"]
    scope.signals = [item for item in retained if item[1].WhichOneof("payload") == "signal"]
    scope.event_snapshot = [record.event for _, record in scope.events]
    scope.signal_snapshot = [record.signal for _, record in scope.signals]
    active_ids = _active_ids(scope)
    scope.expiries = {
        identity: expiry
        for identity, expiry in scope.expiries.items()
        if identity in active_ids
    }
    scope.next_expiry_ns = min(scope.expiries.values(), default=0)
    emissions = sorted(
        (observed_ns, identity)
        for identity, observed_ns in scope.emitted.items()
    )[-max_scope_records :]
    scope.emitted = {identity: observed_ns for observed_ns, identity in emissions}
    after = _active_ids(scope)
    return _Eviction(
        changed=before_count != len(scope.events) + len(scope.signals),
        event_refs=tuple(sorted(value for key, value in before_events.items() if key not in after)),
        signal_refs=tuple(sorted(value for key, value in before_signals.items() if key not in after)),
    )


def _active_ids(scope):
    return {_record_id(record) for _, record in [*scope.events, *scope.signals]}


def _observed_at(record) -> int:
    if record.WhichOneof("payload") == "event" and record.event.occurred_at_ns:
        return record.event.occurred_at_ns
    return record.context.observed_at_unix_nano


def _record_order(value):
    observed_ns, record = value
    payload = record.WhichOneof("payload")
    identity = record.event.id if payload == "event" else record.signal.id
    return observed_ns, payload, identity


def _failure(record, reason: str, retryable: bool):
    return streaming_pb2.DetectionFailure(
        telemetry=record,
        reason_code=reason,
        message=reason,
        retryable=retryable,
    )


def _record_id(record) -> str:
    payload = record.WhichOneof("payload")
    identity = record.event.id if payload == "event" else record.signal.id
    return payload + ":" + identity


def _policy_identity(record):
    context = record.context
    return context.tenant_id, context.policy_id, context.policy_version


def _retention_ns(policy) -> int:
    if policy is None:
        return DEFAULT_STATE_RETENTION_NS
    return policy.detection.converge.state_retention_ns or DEFAULT_STATE_RETENTION_NS

