from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


SCHEMA_VERSION = "experience_v2"
TRAJECTORY_VERSION_V2 = "sft_v2"

EFFECTIVE = "effective"
HIGH_RISK = "high_risk"
INEFFECTIVE = "ineffective"
EFFECT_LABELS = (EFFECTIVE, HIGH_RISK, INEFFECTIVE)

DEFAULT_MIN_PROGRESS_SCORE = 0.4

_PHASE_ALIASES = {
    "containment": "containment",
    "assessment": "assessment",
    "preservation": "preservation",
    "eviction": "eradication",
    "eradication": "eradication",
    "hardening": "hardening",
    "restoration": "recovery",
    "recovery": "recovery",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_phase(value: Any) -> str:
    normalized = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    normalized = "_".join(part for part in normalized.split("_") if part)
    return _PHASE_ALIASES.get(normalized, normalized or "containment")


def risk_score_from_evaluation(
    step_evaluation: dict[str, Any],
    execution_result: dict[str, Any],
) -> tuple[float, list[str]]:
    """Normalized risk score plus concrete post-action safety evidence."""
    safety = (step_evaluation.get("safety_assessment") or {}) if isinstance(step_evaluation, dict) else {}
    introduced_raw = safety.get("introduced_policy_violations")
    violations = [
        str(item).strip()
        for item in (introduced_raw or [])
        if str(item).strip()
    ]
    collateral = safety.get("collateral_damage_delta") or {}
    collateral_hits: list[str] = []
    if isinstance(collateral, dict):
        for name, value in collateral.items():
            try:
                amount = float(value or 0)
            except (TypeError, ValueError):
                amount = 0.0
            if amount > 0:
                collateral_hits.append(f"{name}={amount:g}")
    evidence = violations + collateral_hits
    # Legacy trajectories do not contain before/after safety deltas. Avoid
    # mislabeling pre-existing service failures as effects of every action.
    if introduced_raw is None and not collateral:
        explicit_outcome = str((step_evaluation.get("summary") or {}).get("step_outcome") or "").lower()
        explicit_risk = "collateral" in explicit_outcome or "high_risk" in explicit_outcome
        if explicit_risk:
            legacy = safety.get("policy_violations") or execution_result.get("policy_violations") or []
            violations = [str(item).strip() for item in legacy if str(item).strip()]
            evidence = violations or [explicit_outcome]
    # One validated safety failure is sufficient for a high-risk label. More
    # failures increase rank within the negative partition but remain bounded.
    return min(1.0, 0.5 * len(violations) + 0.35 * len(collateral_hits)), evidence


def progress_score_from_evaluation(step_evaluation: dict[str, Any], phase: str) -> float:
    if not isinstance(step_evaluation, dict):
        return 0.0
    primary_phase = normalize_phase((step_evaluation.get("summary") or {}).get("primary_phase") or phase)
    recovery = step_evaluation.get("recovery_assessment") or {}
    for assessment in recovery.get("phase_assessments", []) or []:
        if normalize_phase(assessment.get("phase")) != primary_phase:
            continue
        before = float(assessment.get("score_before") or 0.0)
        after = float(assessment.get("score_after") or 0.0)
        delta = max(after - before, 0.0)
        if delta > 0:
            return round(delta, 4)
    summary = step_evaluation.get("summary") or {}
    if bool(summary.get("primary_phase_completed")):
        return 1.0
    if bool(summary.get("primary_phase_progressed")):
        return 0.5
    return 0.0


def derive_effect_label(
    *,
    exec_status: str,
    step_evaluation: dict[str, Any],
    phase: str,
    execution_result: dict[str, Any] | None = None,
    min_progress_score: float = DEFAULT_MIN_PROGRESS_SCORE,
) -> str:
    """The Harness-side action-effect label y in {effective, high_risk, ineffective}.

    HighRisk dominates: an action that introduced a validated policy violation or
    collateral damage is high-risk even when it also made local recovery progress.
    Effective requires real execution success plus verified recovery progress.
    Everything else is ineffective.
    """
    summary = (step_evaluation.get("summary") or {}) if isinstance(step_evaluation, dict) else {}
    risk_score, _evidence = risk_score_from_evaluation(step_evaluation, execution_result or {})
    if risk_score > 0:
        return HIGH_RISK
    progress_score = progress_score_from_evaluation(step_evaluation, phase)
    is_effective = (
        str(exec_status or "").strip() == "success"
        and bool(summary.get("primary_phase_progressed"))
        and progress_score >= float(min_progress_score)
    )
    return EFFECTIVE if is_effective else INEFFECTIVE


def stable_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def text_digest(*parts: Any, limit: int = 16) -> str:
    blob = "||".join(str(part or "").strip() for part in parts)
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()[:limit]


def truncate_text(value: Any, limit: int = 600) -> str:
    text = str(value or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit] + f"...(truncated,{len(text)} chars)"


def compact_whitespace(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip())


def maybe_parse_json_object(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if not isinstance(raw, str):
        return {}
    text = raw.strip()
    if not text:
        return {}
    try:
        payload = json.loads(text)
    except Exception:
        return {}
    return dict(payload) if isinstance(payload, dict) else {}


@dataclass(slots=True)
class ExperienceRecord:
    experience_id: str
    schema_version: str
    lab_id: str
    source_run_id: str
    incident_type_text: str
    attack_type: str
    phase: str
    state_before_summary: str
    state_query_text: str
    state_fingerprint: dict[str, Any]
    tool_capability: str
    action_template: str
    action_args: dict[str, Any]
    target_entities: list[Any]
    action_signature: str
    effect_summary: str
    progress_score: float
    primary_phase_completed: bool
    created_at: str
    # Paper tuple fields: yi (effect label) and fi (execution feedback).
    # Defaults keep stores written with experience_v1 readable.
    effect_label: str = EFFECTIVE
    execution_feedback_summary: str = ""
    risk_score: float = 0.0
    # Per-cluster occurrence counts over {effective, high_risk, ineffective}
    # for records sharing the same state-action signature. Ineffective
    # outcomes remain visible here but are never retrieved for the Planner.
    cluster_outcome_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class RetrievedExperience:
    experience_id: str
    similarity_score: float
    phase: str
    state_before_summary: str
    action_template: str
    effect_summary: str
    progress_score: float
    tool_capability: str
    attack_type: str
    effect_label: str = EFFECTIVE
    execution_feedback_summary: str = ""
    risk_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
