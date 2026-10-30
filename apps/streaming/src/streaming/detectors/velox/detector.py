"""Velox: adaptive quantile thresholding over endpoint model candidates.

Velox (USENIX Security 2025) detects anomalies by scoring entities and raising
an alert only when a score stands out from recent behaviour. SysArmor keeps a
single process-anomaly model on the endpoint, so this Detector does not train
or load a second model: it reuses the endpoint MODEL+CANDIDATE ScoreSignal --
whose ``local_rarity`` already carries the endpoint anomaly score -- and applies
a bounded, adaptive quantile threshold to promote the outstanding candidates to
a cloud Graph Conclusion. No provenance-graph correlation is performed.
"""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass

from packages.contracts.proto.incident.v1 import incident_pb2
from packages.contracts.proto.signal.v1 import signal_pb2

from streaming.detectors.contracts import (
    DetectorInputs,
    DetectionFinding,
    DetectionResult,
    RequiredInput,
    StateRequirements,
)
from streaming.detectors.velox.state import Scoring, VeloxState
from streaming.graph.state import entity_id

VELOX_FEATURE_SCHEMA = "FeatureSchemaV4"
PERCENTILE = 0.95
MIN_SCORINGS = 32
MAX_SCORINGS = 512


@dataclass(frozen=True)
class Candidate:
    signal: object
    node_id: str
    subject: object


@dataclass(frozen=True)
class Rejected:
    signal_id: str
    reason: str


class VeloxDetector:
    name = "velox"
    version = "1"
    required_inputs = (RequiredInput.SIGNAL,)
    trigger_inputs = (RequiredInput.SIGNAL,)
    signal_kinds = frozenset({signal_pb2.DETECTOR_KIND_MODEL})
    state_requirements = StateRequirements(keyed=True, version=1)

    def analyze(self, inputs: DetectorInputs) -> DetectionResult:
        state = VeloxState.decode(inputs.detector_state)
        candidates, rejected = _candidates(_candidate_inputs(inputs))
        scorings = _expire(state.scorings, inputs.delta.expired_signal_refs)
        threshold = _threshold(scorings)
        warmup = len(scorings) >= MIN_SCORINGS
        conclusions, findings = [], []
        for candidate in candidates:
            score = float(candidate.signal.local_rarity)
            if not math.isfinite(score):
                rejected.append(Rejected(candidate.signal.id, "non_finite_score"))
                continue
            if warmup and score > threshold:
                conclusion = _conclusion(candidate, score)
                conclusions.append(conclusion)
                findings.append(_finding(candidate, conclusion, score))
            scorings = _record(scorings, candidate.signal.id, score)
        return DetectionResult(
            algorithm_name=self.name,
            algorithm_version=self.version,
            derived_signals=tuple(conclusions),
            findings=tuple(findings),
            diagnostics=_diagnostics(scorings, threshold, warmup, rejected),
            state_update=VeloxState(scorings).encode(),
        )

    def diagnostics(self) -> dict:
        return {}


def _candidate_inputs(inputs):
    if not inputs.detector_state:
        return inputs.candidates
    if inputs.delta.new_signals or inputs.delta.expired_signal_refs:
        return inputs.batch.new_candidates if inputs.batch is not None else inputs.delta.new_candidates
    return inputs.candidates


def _candidates(signals):
    accepted, rejected = {}, []
    for signal in signals:
        candidate, reason = _candidate(signal)
        if reason:
            rejected.append(Rejected(signal.id, reason))
        elif candidate is not None:
            accepted[candidate.signal.id] = candidate
    return tuple(accepted[key] for key in sorted(accepted)), tuple(rejected)


def _candidate(signal):
    if signal.where != signal_pb2.SIGNAL_WHERE_ENDPOINT:
        return None, "not_endpoint_signal"
    if not (
        signal.detector_kind == signal_pb2.DETECTOR_KIND_MODEL
        and signal.stage == signal_pb2.SIGNAL_STAGE_CANDIDATE
    ):
        return None, "not_model_candidate"
    if not all(
        (signal.model_ref, signal.model_version, signal.model_digest, signal.feature_schema)
    ):
        return None, "incomplete_model_identity"
    if signal.feature_schema != VELOX_FEATURE_SCHEMA:
        return None, "not_velox_model"
    if not signal.event_refs:
        return None, "missing_event_refs"
    subjects = [
        item
        for item in signal.entities
        if item.kind.strip().lower() == "process" and item.role.strip().lower() == "subject"
    ]
    if len(subjects) != 1:
        return None, "invalid_process_subject"
    node_id = entity_id("process", subjects[0].key)
    if not node_id:
        return None, "invalid_process_subject"
    return Candidate(signal, node_id, subjects[0]), ""


def _threshold(scorings):
    return nearest_rank([item.score for item in scorings], PERCENTILE)


def nearest_rank(values, quantile):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    rank = max(1, int(math.ceil(quantile * len(ordered))))
    return ordered[rank - 1]


def _expire(scorings, expired_refs):
    expired = set(expired_refs)
    return tuple(item for item in scorings if item.signal_id not in expired)


def _record(scorings, signal_id, score):
    without = tuple(item for item in scorings if item.signal_id != signal_id)
    return tuple([*without, Scoring(signal_id, score)][-MAX_SCORINGS:])


def _conclusion(candidate, score):
    source = candidate.signal
    conclusion = signal_pb2.Signal(
        id="cloud-sig-velox-" + hashlib.sha256(source.id.encode()).hexdigest()[:16],
        name="velox_anomaly",
        where=signal_pb2.SIGNAL_WHERE_CLOUD,
        stage=signal_pb2.SIGNAL_STAGE_CONCLUSION,
        detector_kind=signal_pb2.DETECTOR_KIND_GRAPH,
        base_risk=_risk(score),
        local_rarity=score,
        event_refs=sorted(set(source.event_refs)),
        signal_refs=[source.id],
        lineage_id=source.lineage_id,
        labels={**dict(source.labels), "detector": "velox"},
    )
    conclusion.entities.extend(source.entities)
    return conclusion


def _risk(score):
    return min(100, max(1, int(score * 20)))


def _finding(candidate, conclusion, score):
    source = candidate.signal
    node = incident_pb2.GraphNode(id=candidate.node_id, kind="process", label=candidate.node_id)
    node.entities.append(candidate.subject)
    evidence = incident_pb2.EvidenceSubgraph()
    evidence.nodes.append(node)
    return DetectionFinding(
        correlation_key=f"velox:{source.id}",
        conclusion=conclusion,
        evidence=evidence,
        contributors=(source,),
        event_refs=tuple(sorted(set(source.event_refs))),
        edge_refs=(),
        signal_refs=(source.id,),
        node_scores={candidate.node_id: float(score)},
    )


def _diagnostics(scorings, threshold, warmup, rejected):
    return {
        "score_count": len(scorings),
        "threshold": threshold,
        "warmup_ready": warmup,
        "rejected_signals": tuple(
            {"signal_id": item.signal_id, "reason": item.reason} for item in rejected
        ),
    }