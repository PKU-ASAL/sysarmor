from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .embeddings import build_embedder, resolve_model_path
from .schema import (
    DEFAULT_MIN_PROGRESS_SCORE,
    EFFECTIVE,
    EFFECT_LABELS,
    HIGH_RISK,
    INEFFECTIVE,
    ExperienceRecord,
    SCHEMA_VERSION,
    TRAJECTORY_VERSION_V2,
    compact_whitespace,
    derive_effect_label,
    maybe_parse_json_object,
    normalize_phase,
    progress_score_from_evaluation,
    risk_score_from_evaluation,
    stable_json,
    text_digest,
    truncate_text,
    utc_now_iso,
)
from .store import ExperienceStore


SECTION_RE_TEMPLATE = r"{start}\n(?P<body>.*?)(?:\n{end}|\Z)"


def _extract_section(prompt_text: str, start: str, end: str) -> str:
    pattern = SECTION_RE_TEMPLATE.format(start=re.escape(start), end=re.escape(end))
    match = re.search(pattern, str(prompt_text or ""), flags=re.DOTALL)
    return str(match.group("body") if match else "").strip()


def _extract_phase(prompt_text: str) -> str:
    match = re.search(r"\[CURRENT PHASE:\s*(.+?)\]", str(prompt_text or ""))
    return str(match.group(1) if match else "").strip()


def _build_state_query_text(
    *,
    phase: str,
    incident_type: str,
    attack_type: str,
    state_before_summary: str,
    exact_values_before: str,
    recent_attempt_feedback_before: str,
) -> str:
    return "\n".join(
        [
            f"Phase: {normalize_phase(phase)}",
            f"IncidentType: {truncate_text(incident_type, 220)}",
            f"AttackType: {truncate_text(attack_type, 120)}",
            truncate_text(state_before_summary, 1200),
            truncate_text(exact_values_before, 900),
            truncate_text(recent_attempt_feedback_before, 240),
        ]
    ).strip()


def _state_fingerprint(
    *,
    phase: str,
    incident_type: str,
    attack_type: str,
    exact_values_before: str,
    tool_capability: str,
) -> dict[str, Any]:
    exact_values = maybe_parse_json_object(exact_values_before)
    return {
        "phase": normalize_phase(phase),
        "attack_type": str(attack_type or "").strip(),
        "incident_type_digest": text_digest(incident_type),
        "tool_capability": str(tool_capability or "").strip(),
        "hostnames": list(exact_values.get("hostnames", []))[:6],
        "file_paths": list(exact_values.get("file_paths", []))[:8],
        "process_names": list(exact_values.get("process_names", []))[:6],
        "query_digest": text_digest(exact_values_before),
    }


def _build_action_template(selected_action: dict[str, Any], mapped_args_snapshot: dict[str, Any]) -> str:
    capability = str(selected_action.get("tool_capability") or "unknown").strip()
    description = compact_whitespace(selected_action.get("description") or "")
    target_entities = selected_action.get("target_entities", [])
    return "\n".join(
        [
            f"Capability: {capability}",
            f"Description: {description}",
            f"Targets: {truncate_text(json.dumps(target_entities, ensure_ascii=False), 320)}",
            f"Args: {truncate_text(json.dumps(mapped_args_snapshot or {}, ensure_ascii=False, sort_keys=True), 320)}",
        ]
    )


def _build_effect_summary(step_evaluation: dict[str, Any], phase: str, progress_score: float, exec_status: str) -> str:
    summary = (step_evaluation.get("summary") or {}) if isinstance(step_evaluation, dict) else {}
    progressed = bool(summary.get("primary_phase_progressed"))
    completed = bool(summary.get("primary_phase_completed"))
    outcome = str(summary.get("step_outcome") or exec_status or "unknown").strip()
    parts = [f"Outcome: {outcome}."]
    if progressed:
        parts.append(f"The action advanced {normalize_phase(phase)}.")
    if completed:
        parts.append(f"The action completed {normalize_phase(phase)}.")
    parts.append(f"Progress score: {progress_score:.3f}.")
    return " ".join(parts)


def _risk_evidence(step_evaluation: dict[str, Any], execution_result: dict[str, Any]) -> tuple[float, list[str]]:
    """Return a normalized risk score and concrete post-action safety evidence."""
    return risk_score_from_evaluation(step_evaluation, execution_result)


def _execution_feedback_summary(
    step_evaluation: dict[str, Any],
    execution_result: dict[str, Any],
    *,
    risk_evidence: list[str],
) -> str:
    summary = (step_evaluation.get("summary") or {}) if isinstance(step_evaluation, dict) else {}
    parts = [
        f"status={str(execution_result.get('status') or 'unknown')}",
        f"outcome={str(summary.get('step_outcome') or execution_result.get('step_outcome') or 'unknown')}",
    ]
    if risk_evidence:
        parts.append("safety=" + ", ".join(risk_evidence[:6]))
    stderr = compact_whitespace(execution_result.get("stderr") or "")
    if stderr:
        parts.append("stderr=" + truncate_text(stderr, 220))
    return "; ".join(parts)


def _progress_score(step_evaluation: dict[str, Any], phase: str) -> float:
    return progress_score_from_evaluation(step_evaluation, phase)


@dataclass(slots=True)
class ExperienceBuildResult:
    records: list[ExperienceRecord]
    skipped_runs: int
    scanned_runs: int
    duplicate_records: int


class ExperienceRecorder:
    def __init__(self, input_root: str | Path, *, min_progress_score: float = DEFAULT_MIN_PROGRESS_SCORE):
        self.input_root = Path(input_root)
        self.min_progress_score = max(float(min_progress_score), 0.0)

    def scan_run_dirs(self, latest_only: bool = False, lab_filter: str = "") -> list[Path]:
        lab_filter = str(lab_filter or "").strip()
        run_dirs: list[Path] = []
        if not self.input_root.exists():
            return run_dirs
        for lab_dir in sorted(self.input_root.iterdir()):
            if not lab_dir.is_dir():
                continue
            if lab_filter and lab_filter not in lab_dir.name:
                continue
            candidates = sorted(path for path in lab_dir.iterdir() if path.is_dir())
            if latest_only and candidates:
                candidates = [candidates[-1]]
            run_dirs.extend(candidates)
        return run_dirs

    def build_records(self, *, latest_only: bool = False, lab_filter: str = "") -> ExperienceBuildResult:
        records: list[ExperienceRecord] = []
        skipped_runs = 0
        duplicate_records = 0
        seen_keys: dict[str, ExperienceRecord] = {}
        outcome_counts: dict[str, dict[str, int]] = {}
        run_dirs = self.scan_run_dirs(latest_only=latest_only, lab_filter=lab_filter)
        for run_dir in run_dirs:
            trajectory_path = run_dir / "sft_training_trajectory.json"
            report_path = run_dir / "final_execution_report.json"
            if not trajectory_path.exists() or not report_path.exists():
                skipped_runs += 1
                continue
            current_records = self._build_records_for_run(run_dir, trajectory_path, report_path)
            for record in current_records:
                dedupe_key = text_digest(
                    stable_json(record.state_fingerprint),
                    record.action_signature,
                    limit=24,
                )
                counts = outcome_counts.setdefault(
                    dedupe_key, {EFFECTIVE: 0, HIGH_RISK: 0, INEFFECTIVE: 0}
                )
                counts[record.effect_label] = counts.get(record.effect_label, 0) + 1
                existing = seen_keys.get(dedupe_key)
                # For the same state/action signature, a validated dangerous
                # outcome takes precedence over an effective one. This mirrors
                # the paper's risk-first aggregation rule. The cluster retains
                # occurrence counts over all three effect outcomes.
                record_priority = (1 if record.effect_label == HIGH_RISK else 0, record.risk_score, record.progress_score)
                existing_priority = (
                    (1 if existing.effect_label == HIGH_RISK else 0, existing.risk_score, existing.progress_score)
                    if existing is not None else (-1, -1.0, -1.0)
                )
                if existing is None or record_priority > existing_priority:
                    if existing is not None:
                        duplicate_records += 1
                    seen_keys[dedupe_key] = record
                else:
                    duplicate_records += 1
        for dedupe_key, record in seen_keys.items():
            record.cluster_outcome_counts = dict(outcome_counts.get(dedupe_key) or {})
        records = list(seen_keys.values())
        records.sort(key=lambda item: (item.phase, item.lab_id, -item.progress_score, item.experience_id))
        return ExperienceBuildResult(
            records=records,
            skipped_runs=skipped_runs,
            scanned_runs=len(run_dirs),
            duplicate_records=duplicate_records,
        )

    def write_store(
        self,
        output_dir: str | Path,
        *,
        latest_only: bool = False,
        lab_filter: str = "",
        embedding_backend: str = "auto",
        embedding_model_path: str | None = None,
    ) -> dict[str, Any]:
        result = self.build_records(latest_only=latest_only, lab_filter=lab_filter)
        resolved_model_path = resolve_model_path(embedding_model_path)
        embedder = build_embedder(
            backend_name=embedding_backend,
            model_path=resolved_model_path,
            allow_fallback=str(embedding_backend or "auto").strip().lower() == "auto",
        )
        vectors = embedder.encode(record.state_query_text for record in result.records)
        effective_count = sum(1 for record in result.records if record.effect_label == EFFECTIVE)
        high_risk_count = sum(1 for record in result.records if record.effect_label == HIGH_RISK)
        ineffective_count = sum(1 for record in result.records if record.effect_label == INEFFECTIVE)
        ExperienceStore(output_dir).write(
            records=result.records,
            vectors=vectors,
            embedding_backend=embedder.backend_name,
            embedding_dim=embedder.dim,
            embedding_model_path=resolved_model_path if embedder.backend_name != "hashing_v1" else "",
            build_stats={
                "scanned_runs": result.scanned_runs,
                "skipped_runs": result.skipped_runs,
                "duplicate_records": result.duplicate_records,
                "record_count": len(result.records),
                "effective_count": effective_count,
                "high_risk_count": high_risk_count,
                "ineffective_count": ineffective_count,
                "min_progress_score": self.min_progress_score,
            },
        )
        return {
            "scanned_runs": result.scanned_runs,
            "skipped_runs": result.skipped_runs,
            "duplicate_records": result.duplicate_records,
            "record_count": len(result.records),
            "effective_count": effective_count,
            "high_risk_count": high_risk_count,
            "ineffective_count": ineffective_count,
            "output_dir": str(output_dir),
            "embedding_backend": embedder.backend_name,
            "embedding_model_path": resolved_model_path if embedder.backend_name != "hashing_v1" else "",
            "min_progress_score": self.min_progress_score,
        }

    def _build_records_for_run(
        self,
        run_dir: Path,
        trajectory_path: Path,
        report_path: Path,
    ) -> list[ExperienceRecord]:
        trajectory = json.loads(trajectory_path.read_text(encoding="utf-8"))
        report = json.loads(report_path.read_text(encoding="utf-8"))
        meta = trajectory.get("meta", {}) if isinstance(trajectory, dict) else {}
        global_context = trajectory.get("global_context", {}) if isinstance(trajectory, dict) else {}
        scenario = maybe_parse_json_object(global_context.get("scenario_context", {}))
        incident_type = str(meta.get("incident_type") or "").strip()
        attack_type = str(scenario.get("attack_type") or "").strip()
        trajectory_version = str(meta.get("trajectory_version") or "").strip()
        result_by_action_id = {
            str(item.get("action_id")): item
            for item in (report.get("action_results", []) or [])
            if isinstance(item, dict) and str(item.get("action_id") or "").strip()
        }
        records: list[ExperienceRecord] = []
        for step in trajectory.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            action_id = str(step.get("action_id") or "").strip()
            execution_result = step.get("execution_result") or result_by_action_id.get(action_id) or {}
            step_evaluation = step.get("step_evaluation") or {}
            summary = (step_evaluation.get("summary") or {}) if isinstance(step_evaluation, dict) else {}
            phase = normalize_phase(step.get("phase") or summary.get("primary_phase"))
            selected_action = step.get("selected_action") or {}
            mapped_args_snapshot = step.get("mapped_args_snapshot") or {}
            if trajectory_version == TRAJECTORY_VERSION_V2:
                state_before_summary = str(step.get("gas_snapshot_before") or "").strip()
                exact_values_before = str(step.get("exact_values_before") or "").strip()
                recent_attempt_feedback_before = str(step.get("recent_attempt_feedback_before") or "").strip()
                state_query_text = str(step.get("state_query_text") or "").strip()
            else:
                prompt_text = str(step.get("planner_prompt") or "").strip()
                state_before_summary = _extract_section(
                    prompt_text,
                    "[SCENARIO CONTEXT]:",
                    "[CURRENT PHASE:",
                )
                exact_values_before = _extract_section(
                    prompt_text,
                    "[EXACT VALUES TO REUSE]:",
                    "[RECENT ATTEMPT FEEDBACK]:",
                )
                recent_attempt_feedback_before = _extract_section(
                    prompt_text,
                    "[RECENT ATTEMPT FEEDBACK]:",
                    "[EXECUTION ENVIRONMENT]:",
                )
                state_query_text = _build_state_query_text(
                    phase=phase or _extract_phase(prompt_text),
                    incident_type=incident_type,
                    attack_type=attack_type,
                    state_before_summary=state_before_summary,
                    exact_values_before=exact_values_before,
                    recent_attempt_feedback_before=recent_attempt_feedback_before,
                )
            progress_score = _progress_score(step_evaluation, phase)
            risk_score, risk_evidence = _risk_evidence(step_evaluation, execution_result)
            exec_status = str(execution_result.get("status") or "").strip()
            # Prefer the effect label validated by the Execution Harness at run
            # time; fall back to deriving it from the recorded evaluation for
            # trajectories produced before Harness-side labeling existed.
            explicit_label = str(
                execution_result.get("effect_label") or step.get("effect_label") or ""
            ).strip().lower()
            if explicit_label in EFFECT_LABELS:
                effect_label = explicit_label
                if effect_label == HIGH_RISK and risk_score <= 0:
                    risk_score = 1.0
            else:
                effect_label = derive_effect_label(
                    exec_status=exec_status,
                    step_evaluation=step_evaluation,
                    phase=phase,
                    execution_result=execution_result,
                    min_progress_score=self.min_progress_score,
                )
            is_high_risk = effect_label == HIGH_RISK
            # Ineffective actions are retained so each state-action cluster can
            # summarize Effective/HighRisk/Ineffective occurrences; retrieval
            # filters by label, so they are never exposed to the Planner.
            tool_capability = str(selected_action.get("tool_capability") or execution_result.get("tool_capability") or "unknown").strip()
            action_signature = str(execution_result.get("action_signature") or text_digest(tool_capability, stable_json(mapped_args_snapshot), limit=18))
            fingerprint = _state_fingerprint(
                phase=phase,
                incident_type=incident_type,
                attack_type=attack_type,
                exact_values_before=exact_values_before,
                tool_capability=tool_capability,
            )
            action_template = _build_action_template(selected_action, mapped_args_snapshot)
            record = ExperienceRecord(
                experience_id=f"exp_{text_digest(run_dir.name, action_id, phase, action_signature, limit=20)}",
                schema_version=SCHEMA_VERSION,
                lab_id=str(meta.get("lab") or report.get("lab_id") or run_dir.parent.name),
                source_run_id=str(meta.get("runtime_instance_id") or run_dir.name),
                incident_type_text=incident_type,
                attack_type=attack_type,
                phase=phase,
                state_before_summary=truncate_text(state_before_summary, 2000),
                state_query_text=truncate_text(state_query_text, 2600),
                state_fingerprint=fingerprint,
                tool_capability=tool_capability,
                action_template=action_template,
                action_args=dict(mapped_args_snapshot or {}),
                target_entities=list(selected_action.get("target_entities", []) or []),
                action_signature=action_signature,
                effect_summary=_build_effect_summary(
                    step_evaluation,
                    phase,
                    progress_score,
                    str(execution_result.get("status") or ""),
                ),
                progress_score=progress_score,
                primary_phase_completed=bool(summary.get("primary_phase_completed")),
                created_at=utc_now_iso(),
                effect_label=effect_label,
                execution_feedback_summary=_execution_feedback_summary(
                    step_evaluation,
                    execution_result,
                    risk_evidence=risk_evidence,
                ),
                risk_score=risk_score,
            )
            records.append(record)
        return records
