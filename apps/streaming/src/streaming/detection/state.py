from dataclasses import dataclass, field, replace
from time import perf_counter
import json

from packages.contracts.proto.streaming.v1 import streaming_pb2

from streaming.detectors.contracts import (
    AnalysisContext,
    DetectorDelta,
    RequiredInput,
)
from streaming.detectors.registry import DetectorRegistry
from streaming.detection.analysis import analyze
from streaming.detection.artifacts import analysis_artifacts, artifact_id
from streaming.detection.evidence_retention import retain_evidence_events
from streaming.graph.state import ProvenanceGraph
from streaming.windows.accumulator import WindowBatch
from streaming.detection.state_parts import CampaignState, GraphState, SignalState
from streaming.detection.retention_state import (
    DEFAULT_STATE_RETENTION_NS, MAX_SCOPE_RECORDS, _Eviction, evict,
    _observed_at, _record_order, _failure, _record_id, _policy_identity, _retention_ns,
)



def _diag_write(msg):
    with open("/tmp/flink-diag.log", "a") as f:
        f.write(msg)

@dataclass(frozen=True)
class DetectionResult:
    artifacts: tuple = ()
    late: object | None = None
    failure: object | None = None
    state_rewrite_required: bool = False
    metrics: dict = field(default_factory=dict)
    detector_diagnostics: tuple[dict, ...] = ()
    evidence_gaps: tuple = ()


@dataclass(frozen=True)
class _AppliedChange:
    observed_ns: int
    eviction: _Eviction
    graph_rebuilt: bool
    changed_node_ids: tuple[str, ...]
    changed_edge_ids: tuple[str, ...]
    rewrite_required: bool


@dataclass
class AgentAnalysisContext:
    events: list = field(default_factory=list)
    signals: list = field(default_factory=list)
    emitted: dict[str, int] = field(default_factory=dict)
    expiries: dict[str, int] = field(default_factory=dict)
    latest_ns: int = 0
    next_expiry_ns: int = 0
    graph: ProvenanceGraph | None = None
    rewrite_required: bool = False
    pending_delta: DetectorDelta = field(default_factory=DetectorDelta)
    detector_states: dict[str, bytes] = field(default_factory=dict)
    detector_state_expiries: dict[str, int] = field(default_factory=dict)
    event_snapshot: list = field(default_factory=list)
    signal_snapshot: list = field(default_factory=list)
    graph_state: GraphState = field(default_factory=GraphState)
    signal_state: SignalState = field(default_factory=SignalState)
    campaign_state: CampaignState = field(default_factory=CampaignState)


class DetectionState:
    def __init__(self, max_scope_records=MAX_SCOPE_RECORDS):
        self._scopes: dict[str, AgentAnalysisContext] = {}
        self._max_scope_records = max_scope_records

    def process(self, record, watermark_ns: int, policies: dict) -> DetectionResult:
        return self.process_batch([record], watermark_ns, policies)[0]

    def process_window(self, window: WindowBatch, policies: dict):
        """Process one event-time window as one detector computation unit."""
        return self.process_batch(window.records, window.watermark_ns, policies)

    def process_batch(self, records, watermark_ns: int, policies: dict):
        if not records:
            return []
        _sig_count = sum(1 for r in records if r.WhichOneof("payload") == "signal")
        if _sig_count:
            _sig_names = [r.signal.name for r in records if r.WhichOneof("payload") == "signal"][:3]
            _diag_write(f"[DIAG] process_batch: {len(records)} records, {_sig_count} signals, sig_names={_sig_names}\n")
        _sig_count = sum(1 for r in records if r.WhichOneof("payload") == "signal")
        if _sig_count:
            _diag_write(f"[DIAG] process_batch: {len(records)} records, {_sig_count} signals, sig_names={[r.signal.name for r in records if r.WhichOneof('payload')=='signal'][:3]}\n")
        validation = [self._validate_record(record, watermark_ns, policies) for record in records]
        failures = [result for result in validation if result is not None and result.failure]
        if failures:
            return failures
        accepted_records = [record for record, result in zip(records, validation) if result is None]
        deferred = [result for result in validation if result is not None]
        if not accepted_records:
            return deferred
        started = perf_counter()
        accepted, changes, results, graph_rebuild_calls = self._apply_batch(
            accepted_records, watermark_ns, policies
        )
        apply_ms = (perf_counter() - started) * 1000
        if not accepted:
            return results
        last = accepted[-1]
        scope = self._scopes[last.context.analysis_scope_key]
        delta = scope.pending_delta.merged(self._batch_delta(accepted, changes))
        _sa = self._should_analyze(scope, delta)
        if scope.signal_snapshot:
            _snap_names = [s.name for s in scope.signal_snapshot[:3]]
            _diag_write(f"[DIAG] should_analyze={_sa} signals={len(scope.signal_snapshot)} sig_names={_snap_names}\n")
        if not _sa:
            if DetectorRegistry.affected_by(delta.changed_inputs):
                scope.pending_delta = DetectorDelta(graph_rebuilt=True)
            return [*deferred, *self._measured_results(accepted, changes, apply_ms, graph_rebuild_calls)]
        policy = policies[_policy_identity(last)]
        result = self._analyze(scope, last, policy, watermark_ns, delta)
        return [*deferred, *self._measured_results(accepted, changes, apply_ms, graph_rebuild_calls, result)]

    def _measured_results(self, records, changes, apply_ms, graph_rebuild_calls, analysis=None):
        started = perf_counter()
        outputs = self._direct_results(records, changes, analysis)
        scope = self._scopes[records[-1].context.analysis_scope_key]
        selection_started = perf_counter()
        retained, gaps = retain_evidence_events(scope.events, records, analysis)
        outputs[-1] = replace(outputs[-1],
                              artifacts=outputs[-1].artifacts + retained, evidence_gaps=gaps)
        metrics = {
            **outputs[-1].metrics,
            "apply_ms": apply_ms,
            "retention_select_ms": (perf_counter() - selection_started) * 1000,
            "retained_events": len(retained),
            "missing_evidence_events": sum(len(json.loads(gap.message)["missing_event_refs"])
                                           for gap in gaps),
            "artifact_build_ms": (perf_counter() - started) * 1000,
            "graph_rebuild_calls": graph_rebuild_calls,
        }
        outputs[-1] = replace(outputs[-1], metrics=metrics)
        return outputs

    def _apply_batch(self, records, watermark_ns, policies):
        accepted, changes = [], []
        for record in records:
            context = record.context
            policy = policies[_policy_identity(record)]
            scope = self._scopes.setdefault(
                context.analysis_scope_key, AgentAnalysisContext()
            )
            observed_ns = _observed_at(record)
            change = self._apply(scope, record, policy, observed_ns, defer_rebuild=True)
            self._expire_detector_states(scope, scope.latest_ns)
            accepted.append(record)
            changes.append(change)
        dirty_scopes = {record.context.analysis_scope_key for record, change in zip(accepted, changes) if change.graph_rebuilt}
        for scope_key in dirty_scopes:
            scope = self._scopes[scope_key]
            scope.graph = ProvenanceGraph.from_events(self._events(scope))
            scope.graph_state.graph = scope.graph
            rebuilt_nodes = scope.graph.node_ids()
            rebuilt_edges = tuple(edge_id for edge_id, _ in scope.graph.edges())
            changes = [
                replace(change, changed_node_ids=rebuilt_nodes,
                        changed_edge_ids=rebuilt_edges)
                if record.context.analysis_scope_key == scope_key and change.graph_rebuilt
                else change
                for record, change in zip(accepted, changes)
            ]
        return accepted, changes, [], len(dirty_scopes)

    @staticmethod
    def _validate_record(record, watermark_ns, policies):
        context = record.context
        policy = policies.get((context.tenant_id, context.policy_id, context.policy_version))
        if policy is None:
            return DetectionResult(failure=_failure(record, "policy_version_unavailable", True))
        if policy.tenant_id != context.tenant_id:
            return DetectionResult(failure=_failure(record, "policy_tenant_mismatch", False))
        observed_ns = _observed_at(record)
        if watermark_ns > 0 and observed_ns <= watermark_ns:
            return DetectionResult(
                late=streaming_pb2.LateTelemetry(
                    telemetry=record, watermark_unix_nano=watermark_ns
                )
            )
        return None

    @staticmethod
    def _batch_delta(records, changes):
        return DetectorDelta(
            new_events=tuple(record.event for record in records if record.WhichOneof("payload") == "event"),
            new_signals=tuple(record.signal for record in records if record.WhichOneof("payload") == "signal"),
            expired_event_refs=tuple(sorted({ref for change in changes for ref in change.eviction.event_refs})),
            expired_signal_refs=tuple(sorted({ref for change in changes for ref in change.eviction.signal_refs})),
            changed_node_ids=tuple(sorted({node for change in changes for node in change.changed_node_ids})),
            changed_edge_ids=tuple(sorted({edge for change in changes for edge in change.changed_edge_ids})),
            graph_rebuilt=any(change.graph_rebuilt for change in changes),
        )

    def _direct_results(self, records, changes, result=None):
        outputs = []
        for index, record in enumerate(records):
            scope = self._scopes[record.context.analysis_scope_key]
            artifacts = self._new_artifacts(
                scope,
                record,
                changes[index].observed_ns,
                result if index == len(records) - 1 else None,
            )
            outputs.append(
                DetectionResult(
                    artifacts=artifacts,
                    state_rewrite_required=changes[index].rewrite_required,
                    metrics=result.metrics if result is not None and index == len(records) - 1 else {},
                    detector_diagnostics=(result.detector_diagnostics
                        if result is not None and index == len(records) - 1 else ()),
                )
            )
        return outputs

    def _apply(self, scope, record, policy, observed_ns, defer_rebuild=False) -> _AppliedChange:
        previous_order = self._last_record_order(scope)
        current_order = _record_order((observed_ns, record))
        out_of_order = previous_order is not None and current_order < previous_order
        scope.latest_ns = max(scope.latest_ns, observed_ns)
        if record.WhichOneof("payload") == "event":
            scope.events.append((observed_ns, record))
            scope.event_snapshot.append(record.event)
        else:
            scope.signals.append((observed_ns, record))
            scope.signal_snapshot.append(record.signal)
        if out_of_order:
            scope.events.sort(key=_record_order)
            scope.signals.sort(key=_record_order)
            scope.event_snapshot = [item.event for _, item in scope.events]
            scope.signal_snapshot = [item.signal for _, item in scope.signals]
        expiry = observed_ns + _retention_ns(policy)
        scope.expiries[_record_id(record)] = expiry
        scope.next_expiry_ns = min(scope.next_expiry_ns or expiry, expiry)
        eviction = evict(scope, self._max_scope_records)
        graph_rebuilt = scope.graph is None or eviction.changed or (
            out_of_order and record.WhichOneof("payload") == "event"
        )
        changed_nodes, changed_edges = (), ()
        if graph_rebuilt and not defer_rebuild:
            scope.graph = ProvenanceGraph.from_events(self._events(scope))
            scope.graph_state.graph = scope.graph
            changed_nodes = scope.graph.node_ids()
            changed_edges = tuple(edge_id for edge_id, _ in scope.graph.edges())
        elif record.WhichOneof("payload") == "event" and scope.graph is not None:
            graph_change = scope.graph.add_event(record.event)
            changed_nodes = graph_change.node_ids
            changed_edges = graph_change.edge_ids
        rewrite_required = scope.rewrite_required or eviction.changed or out_of_order
        return _AppliedChange(
            observed_ns, eviction, graph_rebuilt, changed_nodes,
            changed_edges, rewrite_required,
        )

    def _should_analyze(self, scope, delta) -> bool:
        available = {RequiredInput.PROVENANCE_EDGE}
        if scope.events:
            available.add(RequiredInput.NORMALIZED_EVENT)
        if scope.signals:
            available.add(RequiredInput.SIGNAL)
        signal_kinds = frozenset(
            record.signal.detector_kind for _, record in scope.signals
        )
        return DetectorRegistry.triggered_by(
            delta.changed_inputs, frozenset(available), signal_kinds
        )

    @staticmethod
    def _delta(scope, record, change) -> DetectorDelta:
        return scope.pending_delta.merged(DetectorDelta(
            new_events=(record.event,) if record.WhichOneof("payload") == "event" else (),
            new_signals=(record.signal,) if record.WhichOneof("payload") == "signal" else (),
            expired_event_refs=change.eviction.event_refs,
            expired_signal_refs=change.eviction.signal_refs,
            changed_node_ids=change.changed_node_ids,
            changed_edge_ids=change.changed_edge_ids,
            graph_rebuilt=change.graph_rebuilt,
        ))

    @staticmethod
    def _analyze(scope, record, policy, watermark_ns, delta):
        context = record.context
        result = analyze(
            scope.event_snapshot,
            scope.signal_snapshot,
            policy.detection,
            context=AnalysisContext(
                tenant_id=context.tenant_id,
                analysis_scope_key=context.analysis_scope_key,
                policy_id=context.policy_id,
                policy_version=context.policy_version,
                agent_id=context.agent_id,
                watermark_ns=watermark_ns,
                window_start_ns=min(
                    (_observed_at(item) for _, item in [*scope.events, *scope.signals]),
                    default=scope.latest_ns,
                ),
                window_end_ns=scope.latest_ns,
            ),
            graph=scope.graph,
            delta=delta,
            detector_states=scope.detector_states,
            window_id=watermark_ns,
            watermark_ns=watermark_ns,
        )
        scope.pending_delta = DetectorDelta()
        DetectionState._update_detector_states(
            scope, result, scope.latest_ns, policy
        )
        return result

    @staticmethod
    def _update_detector_states(scope, result, observed_ns, policy) -> None:
        active_keys = set(result.detector_states)
        scope.detector_states = result.detector_states
        scope.campaign_state.detector_states = result.detector_states
        scope.detector_state_expiries = {
            key: expiry
            for key, expiry in scope.detector_state_expiries.items()
            if key in active_keys
        }
        scope.campaign_state.detector_state_expiries = scope.detector_state_expiries
        for key, ttl_ns in result.detector_state_updates.items():
            scope.detector_state_expiries[key] = observed_ns + (
                ttl_ns or _retention_ns(policy)
            )

    @staticmethod
    def _new_artifacts(scope, record, observed_ns, result) -> tuple:
        context = record.context
        artifacts = []
        direct = record.signal if record.WhichOneof("payload") == "signal" else None
        for artifact in analysis_artifacts(context, observed_ns, result, direct):
            identity = artifact_id(artifact)
            if identity and identity not in scope.emitted:
                scope.emitted[identity] = observed_ns
                artifacts.append(artifact)
        return tuple(artifacts)

    def event_count(self, scope_key: str) -> int:
        return len(self._scopes.get(scope_key, AgentAnalysisContext()).events)

    def signal_count(self, scope_key: str) -> int:
        return len(self._scopes.get(scope_key, AgentAnalysisContext()).signals)

    def event_ids(self, scope_key: str) -> set[str]:
        return {
            record.event.id
            for _, record in self._scopes.get(scope_key, AgentAnalysisContext()).events
        }

    def accepts_event_changes(self, record) -> bool:
        scope = self._scopes.get(record.context.analysis_scope_key)
        if scope is None:
            return True
        return DetectorRegistry.triggered_by(
            frozenset(
                {RequiredInput.NORMALIZED_EVENT, RequiredInput.PROVENANCE_EDGE}
            ),
            frozenset(
                {
                    RequiredInput.NORMALIZED_EVENT,
                    RequiredInput.PROVENANCE_EDGE,
                    *(
                        [RequiredInput.SIGNAL]
                        if scope.signals
                        else []
                    ),
                }
            ),
            frozenset(
                record.signal.detector_kind for _, record in scope.signals
            ),
        )

    def is_event_in_order(self, record) -> bool:
        scope = self._scopes.get(record.context.analysis_scope_key)
        if scope is None:
            return True
        return _record_order((_observed_at(record), record)) >= self._last_record_order(scope)

    def restore(self, scope_key: str, records, policies=None) -> None:
        scope = AgentAnalysisContext()
        policies = policies or {}
        restored = [(_observed_at(record), record) for record in records]
        ordered = sorted(restored, key=_record_order)
        scope.rewrite_required = ordered != restored
        for observed_ns, record in ordered:
            scope.latest_ns = max(scope.latest_ns, observed_ns)
            target = scope.events if record.WhichOneof("payload") == "event" else scope.signals
            target.append((observed_ns, record))
            policy = policies.get(_policy_identity(record))
            scope.expiries[_record_id(record)] = observed_ns + (
                _retention_ns(policy) if policy is not None else DEFAULT_STATE_RETENTION_NS
            )
        scope.next_expiry_ns = min(scope.expiries.values(), default=0)
        self._scopes[scope_key] = scope
        scope.event_snapshot = [item.event for _, item in scope.events]
        scope.signal_snapshot = [item.signal for _, item in scope.signals]
        scope.graph = ProvenanceGraph.from_events(self._events(scope))
        scope.pending_delta = DetectorDelta(graph_rebuilt=True)

    def restore_emissions(self, scope_key: str, emissions) -> None:
        scope = self._scopes.setdefault(scope_key, AgentAnalysisContext())
        scope.emitted = {identity: observed_ns for observed_ns, identity in emissions}

    def restore_detector_states(self, scope_key: str, states, expiries=()) -> None:
        scope = self._scopes.setdefault(scope_key, AgentAnalysisContext())
        scope.detector_states = {str(key): bytes(value) for key, value in states}
        scope.detector_state_expiries = {
            str(key): int(value)
            for key, value in expiries
            if str(key) in scope.detector_states
        }

    def detector_states(self, scope_key: str) -> dict[str, bytes]:
        scope = self._scopes.get(scope_key, AgentAnalysisContext())
        return dict(scope.detector_states)

    def scope_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self._scopes))

    def detector_state_expiries(self, scope_key: str) -> dict[str, int]:
        scope = self._scopes.get(scope_key, AgentAnalysisContext())
        return dict(scope.detector_state_expiries)

    def next_cleanup_ns(self, scope_key: str) -> int:
        scope = self._scopes.get(scope_key, AgentAnalysisContext())
        return min(
            filter(
                None,
                [scope.next_expiry_ns, *scope.detector_state_expiries.values()],
            ),
            default=0,
        )

    def emissions(self, scope_key: str):
        scope = self._scopes.get(scope_key, AgentAnalysisContext())
        return sorted((observed_ns, identity) for identity, observed_ns in scope.emitted.items())

    def cleanup(self, scope_key: str, timestamp_ns: int, policy) -> int:
        """Evict expired records; return how many were removed (0 = no-op)."""
        scope = self._scopes.setdefault(scope_key, AgentAnalysisContext())
        scope.latest_ns = max(scope.latest_ns, timestamp_ns)
        before = len(scope.events) + len(scope.signals)
        eviction = evict(scope, self._max_scope_records)
        self._expire_detector_states(scope, scope.latest_ns)
        if eviction.changed:
            scope.event_snapshot = [item.event for _, item in scope.events]
            scope.signal_snapshot = [item.signal for _, item in scope.signals]
            scope.graph = ProvenanceGraph.from_events(self._events(scope))
            scope.pending_delta = scope.pending_delta.merged(DetectorDelta(
                expired_event_refs=eviction.event_refs,
                expired_signal_refs=eviction.signal_refs,
                changed_node_ids=scope.graph.node_ids(),
                changed_edge_ids=tuple(edge_id for edge_id, _ in scope.graph.edges()),
                graph_rebuilt=True,
            ))
        return before - len(scope.events) - len(scope.signals)

    def records(self, scope_key: str):
        scope = self._scopes.get(scope_key, AgentAnalysisContext())
        return [record for _, record in sorted([*scope.events, *scope.signals], key=_record_order)]

    def mark_persisted(self, scope_key: str) -> None:
        scope = self._scopes.get(scope_key)
        if scope is not None:
            scope.rewrite_required = False

    @staticmethod
    def _expire_detector_states(scope: AgentAnalysisContext, timestamp_ns: int) -> None:
        expired = {
            key
            for key in scope.detector_states
            if scope.detector_state_expiries.get(key, 0) <= timestamp_ns
        }
        for key in expired:
            scope.detector_states.pop(key, None)
            scope.detector_state_expiries.pop(key, None)

    @staticmethod
    def _events(scope: AgentAnalysisContext) -> list:
        return [record.event for _, record in scope.events]

    @staticmethod
    def _last_record_order(scope: AgentAnalysisContext):
        tails = [values[-1] for values in (scope.events, scope.signals) if values]
        return max(map(_record_order, tails), default=None)
